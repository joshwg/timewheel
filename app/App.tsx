// App: signs in, locks and unlocks, and moves between screens.
//
// Phases: loading → login (no token) → pinSetup (token, no PIN) → locked
// (PIN or biometrics) → ready. The app locks again after LOCK_AFTER_MS in
// the background. Screens form a small stack in state; Android's back
// button pops it.
//
// Notifications: tapping one opens its task (after unlocking); pressing
// its Done button marks the task done straight away (iOS has the phone
// unlocked first) and says so once the app is unlocked.
import * as Notifications from 'expo-notifications';
import { StatusBar } from 'expo-status-bar';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Alert, AppState, BackHandler, StyleSheet, View } from 'react-native';
import { SafeAreaProvider, SafeAreaView } from 'react-native-safe-area-context';

import { Api, type Me, SignedOutError, type TaskDetail } from './src/api';
import { APP_VERSION } from './src/appVersion';
import { LOCK_AFTER_MS } from './src/config';
import { dismissTask, intentOf, type NotificationAction, type NotificationIntent, registerForPush } from './src/notifications';
import { BookScreen } from './src/screens/BookScreen';
import { setClock24 } from './src/format';
import { AboutScreen } from './src/screens/AboutScreen';
import { ActivityScreen } from './src/screens/ActivityScreen';
import { LoginScreen } from './src/screens/LoginScreen';
import { PinScreen } from './src/screens/PinScreen';
import { SettingsScreen } from './src/screens/SettingsScreen';
import { TaskDetailScreen } from './src/screens/TaskDetailScreen';
import { TaskFormScreen } from './src/screens/TaskFormScreen';
import { TaskAdminScreen } from './src/screens/TaskAdminScreen';
import { TaskListScreen } from './src/screens/TaskListScreen';
import { clearSession, firstNotice, hasPin, loadSession, saveSession, type Session } from './src/storage';
import { useTheme } from './src/theme';
import { downloadUpdate, updateFor } from './src/update';

type Phase = 'loading' | 'login' | 'pinSetup' | 'locked' | 'ready';

type Route =
  | { name: 'list' }
  | { name: 'task'; id: number }
  | { name: 'form'; editing: TaskDetail | null }
  | { name: 'settings' }
  | { name: 'about' }
  | { name: 'books' }
  | { name: 'activity' }
  | { name: 'book'; id: number | null } // null: a new book
  | { name: 'pin' };

export default function App() {
  return (
    <SafeAreaProvider>
      <Main />
    </SafeAreaProvider>
  );
}

function Main() {
  const t = useTheme();
  const [phase, setPhase] = useState<Phase>('loading');
  const [session, setSession] = useState<Session | null>(null);
  const [me, setMe] = useState<Me | null>(null);
  // takeMe keeps the profile, and the clock the screens format times with.
  const takeMe = useCallback((m: Me) => {
    setClock24(m.user.clock24);
    setMe(m);
  }, []);
  const [stack, setStack] = useState<Route[]>([{ name: 'list' }]);
  const [reloadKey, setReloadKey] = useState(0);
  const [banner, setBanner] = useState('');
  const [notice, setNotice] = useState('');
  const [unlockedOnce, setUnlockedOnce] = useState(false);
  const pendingOpen = useRef<number | null>(null);
  const handledIntents = useRef<Set<string>>(new Set());
  const phaseRef = useRef<Phase>(phase);
  phaseRef.current = phase;
  const backgroundAt = useRef<number | null>(null);

  const api = useMemo(() => (session ? new Api(session.server, session.token) : null), [session]);
  const route = stack[stack.length - 1];
  const push = (r: Route) => setStack((s) => [...s, r]);
  const pop = useCallback(() => setStack((s) => (s.length > 1 ? s.slice(0, -1) : s)), []);
  const reload = () => setReloadKey((k) => k + 1);

  // ---- start ----
  useEffect(() => {
    (async () => {
      const s = await loadSession();
      if (!s) return setPhase('login');
      setSession(s);
      setPhase((await hasPin()) ? 'locked' : 'pinSetup');
    })();
  }, []);

  const signOut = useCallback(
    async (why = '') => {
      if (api) api.logout().catch(() => {}); // best effort: the token is forgotten either way
      await clearSession();
      setSession(null);
      setMe(null);
      setUnlockedOnce(false);
      setStack([{ name: 'list' }]);
      setNotice(why);
      setPhase('login');
    },
    [api]
  );

  // Any call that finds the phone signed out on the server ends up here.
  const onError = useCallback(
    (err: unknown) => {
      if (err instanceof SignedOutError) signOut('This phone was signed out. Log in again.');
    },
    [signOut]
  );

  // ---- lock when backgrounded ----
  useEffect(() => {
    const sub = AppState.addEventListener('change', (state) => {
      if (state === 'background') {
        backgroundAt.current = Date.now();
      } else if (state === 'active') {
        const away = backgroundAt.current ? Date.now() - backgroundAt.current : 0;
        backgroundAt.current = null;
        setPhase((p) => (p === 'ready' && away > LOCK_AFTER_MS ? 'locked' : p));
        reload();
      }
    });
    return () => sub.remove();
  }, []);

  // ---- notifications ----
  const handleIntent = useCallback(
    async (intent: NotificationIntent | null) => {
      if (!intent) return;
      await Notifications.clearLastNotificationResponseAsync().catch(() => {});
      const s = session ?? (await loadSession());
      if (!s) return;
      if (intent.action) {
        const api = new Api(s.server, s.token);
        const how: Record<NotificationAction, { send: (id: number, note?: string, dueAt?: string) => Promise<TaskDetail>; did: string; doing: string }> = {
          done: { send: api.complete, did: 'Marked “%” done.', doing: 'mark it done' },
          postpone: { send: api.postpone, did: 'Put “%” off until tomorrow.', doing: 'put it off' },
          skip: { send: api.skip, did: 'Skipped “%” this time.', doing: 'skip it' },
        };
        const { send, did, doing } = how[intent.action];
        try {
          const res = await send(intent.taskId, '', intent.dueAt);
          setBanner(did.replace('%', res.task.title));
          dismissTask(intent.taskId).catch(() => {});
          reload();
        } catch (err) {
          setBanner(`Couldn't ${doing}: ${(err as Error).message}`);
          onError(err);
        }
        return;
      }
      if (phaseRef.current === 'ready') {
        setStack([{ name: 'list' }, { name: 'task', id: intent.taskId }]);
      } else {
        pendingOpen.current = intent.taskId; // opened once unlocked
      }
    },
    [session, onError]
  );

  const handleIntentRef = useRef(handleIntent);
  handleIntentRef.current = handleIntent;

  useEffect(() => {
    const dispatch = (r: Notifications.NotificationResponse | null) => {
      if (!r) return;
      const key = `${r.notification.request.identifier}:${r.actionIdentifier}`;
      if (handledIntents.current.has(key)) return;
      handledIntents.current.add(key);
      if (handledIntents.current.size > 50) {
        const first = handledIntents.current.values().next().value;
        if (first) handledIntents.current.delete(first);
      }
      handleIntentRef.current(intentOf(r));
    };
    Notifications.getLastNotificationResponseAsync().then(dispatch);
    const sub = Notifications.addNotificationResponseReceivedListener(dispatch);
    return () => sub.remove();
  }, []);

  // Says once per version that there is a newer one than this app.
  const tellIfBehind = async (m: Me, server: string) => {
    const update = updateFor(m);
    if (!update || phaseRef.current !== 'ready' || !(await firstNotice(update.version).catch(() => false))) return;
    const text = `Timewheel is now on version ${update.version} and this app is ${APP_VERSION}.`;
    if (update.canDownload) {
      Alert.alert('Update Timewheel', `${text} You can also update later, under Settings → About Timewheel.`, [
        { text: 'Later', style: 'cancel' },
        { text: 'Update app', onPress: () => downloadUpdate(server).catch(() => setBanner("Couldn't open the download.")) },
      ]);
    } else {
      Alert.alert('Update Timewheel', `${text} Install the new version of the app to get what's new.`);
    }
  };

  // ---- once unlocked ----
  useEffect(() => {
    if (phase !== 'ready' || !api) return;
    api.me().then((m) => {
      takeMe(m);
      tellIfBehind(m, api.server);
    }, onError);
    registerForPush(api);
    if (pendingOpen.current) {
      setStack([{ name: 'list' }, { name: 'task', id: pendingOpen.current }]);
      pendingOpen.current = null;
    }
  }, [phase, api, onError]);

  // ---- Android back ----
  useEffect(() => {
    const sub = BackHandler.addEventListener('hardwareBackPress', () => {
      if (phase === 'ready' && stack.length > 1) {
        pop();
        return true;
      }
      return false;
    });
    return () => sub.remove();
  }, [phase, stack.length, pop]);

  // ---- screens ----
  let screen: React.ReactNode = null;
  if (phase === 'login') {
    screen = (
      <LoginScreen
        notice={notice}
        onLoggedIn={async (s) => {
          await saveSession(s);
          setSession(s);
          setNotice('');
          setPhase('pinSetup');
        }}
      />
    );
  } else if (phase === 'pinSetup') {
    screen = (
      <PinScreen
        mode="setup"
        onDone={() => {
          setUnlockedOnce(true);
          setPhase('ready');
        }}
      />
    );
  } else if (phase === 'locked' && !unlockedOnce) {
    screen = (
      <PinScreen
        mode="unlock"
        onDone={() => {
          setUnlockedOnce(true);
          setPhase('ready');
        }}
        onSignOut={() => signOut('Signed out. Log in with your password.')}
      />
    );
  } else if ((phase === 'ready' || (phase === 'locked' && unlockedOnce)) && api) {
    switch (route.name) {
      case 'list':
        screen = (
          <TaskListScreen
            api={api}
            me={me?.user.id ?? 0}
            reloadKey={reloadKey}
            banner={banner}
            onOpen={(id) => {
              setBanner('');
              push({ name: 'task', id });
            }}
            onNew={() => push({ name: 'form', editing: null })}
            onSettings={() => push({ name: 'settings' })}
            onAdmin={() => push({ name: 'books' })}
            onActivity={() => push({ name: 'activity' })}
            onOpenBook={(id) => push({ name: 'book', id })}
            onError={onError}
          />
        );
        break;
      case 'activity':
        screen = (
          <ActivityScreen
            api={api}
            onBack={pop}
            onOpenTask={(id) => push({ name: 'task', id })}
            onOpenBook={(id) => push({ name: 'book', id })}
            onError={onError}
          />
        );
        break;
      case 'books':
        screen = (
          <TaskAdminScreen
            api={api}
            reloadKey={reloadKey}
            me={me?.user.id ?? 0}
            inFamily={!!me?.family}
            onBack={pop}
            onOpenTask={(id) => push({ name: 'task', id })}
            onEditTask={(detail) => push({ name: 'form', editing: detail })}
            onNewTask={() => push({ name: 'form', editing: null })}
            onOpenBook={(id) => push({ name: 'book', id })}
            onNewBook={() => push({ name: 'book', id: null })}
            onChanged={reload}
            onError={onError}
          />
        );
        break;
      case 'book':
        screen = (
          <BookScreen
            key={route.id ?? 'new'}
            api={api}
            id={route.id}
            onBack={pop}
            onOpenBook={(id) => setStack((s) => [...s.slice(0, -1), { name: 'book', id }])}
            onOpenTask={(id) => push({ name: 'task', id })}
            onChanged={reload}
            onError={onError}
          />
        );
        break;
      case 'task':
        screen = (
          <TaskDetailScreen
            key={route.id}
            api={api}
            id={route.id}
            onBack={pop}
            onEdit={(detail) => push({ name: 'form', editing: detail })}
            onOpenBook={(id) => push({ name: 'book', id })}
            onChanged={reload}
            onError={onError}
          />
        );
        break;
      case 'form':
        screen = (
          <TaskFormScreen
            api={api}
            me={me}
            editing={route.editing}
            onBack={pop}
            onSaved={(id) => {
              reload();
              // Replace the form (and an older copy of the task) with the saved task.
              setStack((s) => [...s.slice(0, -1).filter((r) => !(r.name === 'task' && r.id === id)), { name: 'task', id }]);
            }}
            onError={onError}
          />
        );
        break;
      case 'settings':
        screen = (
          <SettingsScreen
            api={api}
            me={me}
            onMe={takeMe}
            onBack={pop}
            onChangePin={() => push({ name: 'pin' })}
            onAbout={() => push({ name: 'about' })}
            onSignOut={() => signOut()}
            onError={onError}
          />
        );
        break;
      case 'about':
        screen = <AboutScreen server={api.server} me={me} onBack={pop} />;
        break;
      case 'pin':
        screen = (
          <PinScreen
            mode="change"
            onDone={pop}
            onCancel={pop}
            onSignOut={() => signOut('Signed out. Log in with your password.')}
          />
        );
        break;
    }
  }

  return (
    <SafeAreaView style={[styles.root, { backgroundColor: t.bg }]} edges={['top', 'bottom']}>
      <StatusBar style={t.dark ? 'light' : 'dark'} />
      <View style={styles.root}>
        {screen}
        {phase === 'locked' && unlockedOnce ? (
          <View style={[StyleSheet.absoluteFill, { backgroundColor: t.bg }]}>
            <PinScreen
              mode="unlock"
              onDone={() => setPhase('ready')}
              onSignOut={() => signOut('Signed out. Log in with your password.')}
            />
          </View>
        ) : null}
      </View>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1 },
});
