// TaskListScreen is the home screen: today's activities (what is due,
// with Done, Tomorrow and Skip buttons, then what was done today, struck
// through), what is coming up (with a Pause menu), and what happened
// today, as the website's Tasks page. Searching, filters, and paused and
// finished tasks are on the Task Admin screen (TaskAdminScreen).
import React, { useCallback, useEffect, useState } from 'react';
import { Pressable, RefreshControl, SectionList, StyleSheet, Text, View } from 'react-native';

import type { Activity, Api, PauseFor, Task } from '../api';
import { REFRESH_EVERY_MS, TODAY_SHOWN } from '../config';
import { NO_FILTER, search } from '../filters';
import { relative, when } from '../format';
import { PauseMenu } from '../PauseMenu';
import { dismissTask } from '../notifications';
import { useTheme } from '../theme';
import { BookIcon, Button, ErrorText, Header, Hint, HorizonChip, statusColor, stripeColor } from '../ui';
import { ActivityList } from '../ActivityList';

type Props = {
  api: Api;
  // Bumped by the app to make the list reload (after an edit, or a Done
  // pressed on a notification).
  reloadKey: number;
  banner?: string;
  onOpen: (id: number) => void;
  onNew: () => void;
  onSettings: () => void;
  onAdmin: () => void; // the Task Admin screen
  onActivity: () => void;
  onOpenBook: (id: number) => void;
  onError: (err: unknown) => void;
  me: number; // the signed-in user's id
};

export function TaskListScreen({
  api,
  reloadKey,
  banner,
  onOpen,
  onNew,
  onSettings,
  onAdmin,
  onActivity,
  onOpenBook,
  onError,
  me,
}: Props) {
  const t = useTheme();
  const [list, setList] = useState<Task[] | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [busyId, setBusyId] = useState<number | null>(null);
  const [busyWhat, setBusyWhat] = useState('');
  const [today, setToday] = useState<{ entries: Activity[]; more: boolean } | null>(null);

  const load = useCallback(async () => {
    try {
      // Today's activity is extra: the list still loads without it (an
      // older server, say).
      const [tasks, log] = await Promise.all([api.tasks(), api.activity({ today: true }).catch(() => null)]);
      setList(tasks);
      setToday(log);
      setError('');
    } catch (err) {
      setError((err as Error).message);
      onError(err);
    }
  }, [api, onError]);

  useEffect(() => {
    load();
    const timer = setInterval(load, REFRESH_EVERY_MS);
    return () => clearInterval(timer);
  }, [load, reloadKey]);

  const refresh = async () => {
    setRefreshing(true);
    await load();
    setRefreshing(false);
  };

  // act answers a task from the list: done, tomorrow (put off a day), skip
  // (not doing it this time) or undo (take back today's done or skip).
  const act = async (task: Pick<Task, 'id'>, what: 'done' | 'postpone' | 'skip' | 'undo') => {
    setBusyId(task.id);
    setBusyWhat(what);
    try {
      await (what === 'done'
        ? api.complete(task.id)
        : what === 'postpone'
          ? api.postpone(task.id)
          : what === 'skip'
            ? api.skip(task.id)
            : api.undo(task.id));
      if (what !== 'undo') dismissTask(task.id).catch(() => {});
      await load();
    } catch (err) {
      setError((err as Error).message);
      onError(err);
    } finally {
      setBusyId(null);
    }
  };

  // pause pauses an upcoming task from its row, for as long as p says.
  const pause = async (task: Task, p: PauseFor) => {
    setBusyId(task.id);
    setBusyWhat('pause');
    try {
      await api.setPaused(task.id, true, p);
      await load();
    } catch (err) {
      setError((err as Error).message);
      onError(err);
    } finally {
      setBusyId(null);
    }
  };

  // Everything, soonest first; paused and finished tasks are on the Task
  // Admin screen.
  const { shown } = search(list ?? [], { ...NO_FILTER, all: true }, me);
  const isDue = (x: Task) => x.status === 'due' || x.status === 'overdue';
  // Done today and not due again yet: shown struck through under today's
  // activities, and still listed under Upcoming at its next time.
  const isDoneToday = (x: Task) => !!x.done_today && !isDue(x);
  const due = [...shown.filter(isDue), ...shown.filter(isDoneToday)];
  const upcoming = shown.filter((x) => x.status === 'upcoming');
  const sections = [
    { key: 'due', title: 'Today Activities', data: due, tone: t.due },
    { key: 'upcoming', title: 'Upcoming', data: upcoming, tone: t.fg },
  ].filter((s) => s.data.length > 0 || (s.key === 'upcoming' && list !== null && list.length > 0));

  return (
    <View style={{ flex: 1 }}>
      <Header
        title="Tasks"
        right={
          <View style={styles.headerLinks}>
            <Pressable accessibilityRole="button" accessibilityLabel="Task Admin" onPress={onAdmin} hitSlop={12}>
              <Text style={{ color: t.accent, fontSize: 16 }}>Task Admin</Text>
            </Pressable>
            <Pressable accessibilityRole="button" accessibilityLabel="Settings" onPress={onSettings} hitSlop={12}>
              <Text style={{ color: t.accent, fontSize: 16 }}>Settings</Text>
            </Pressable>
          </View>
        }
      />
      <SectionList
        sections={sections}
        keyExtractor={(x) => String(x.id)}
        contentContainerStyle={styles.list}
        refreshControl={<RefreshControl refreshing={refreshing} onRefresh={refresh} tintColor={t.accent} />}
        ListHeaderComponent={
          <>
            {banner ? <Text style={[styles.banner, { backgroundColor: t.accentTint, color: t.accent }]}>{banner}</Text> : null}
            <ErrorText>{error}</ErrorText>
          </>
        }
        ListEmptyComponent={
          list === null ? (
            <Hint style={styles.empty}>Loading…</Hint>
          ) : (
            <View style={styles.empty}>
              <Hint style={{ textAlign: 'center' }}>Nothing scheduled yet.</Hint>
              <Button title="Create a task" onPress={onNew} style={{ marginTop: 12 }} />
            </View>
          )
        }
        renderSectionHeader={({ section }) => (
          <>
            <Text style={[styles.section, { color: section.tone }]}>{section.title}</Text>
            {section.key === 'upcoming' && section.data.length === 0 ? (
              <Hint style={{ marginTop: 0, marginBottom: 8 }}>Nothing coming up. Paused and finished tasks are under Task Admin.</Hint>
            ) : null}
          </>
        )}
        ListFooterComponent={
          list && list.length > 0 && today ? (
            <View style={{ marginTop: 18 }}>
              <View style={styles.todayHead}>
                <Text style={[styles.section, { color: t.fg, marginTop: 0 }]}>Things I Did Today</Text>
                <Pressable accessibilityRole="button" onPress={onActivity} hitSlop={12}>
                  <Text style={{ color: t.accent }}>All activity</Text>
                </Pressable>
              </View>
              {today.entries.length > 0 ? (
                <ActivityList
                  entries={today.entries.slice(0, TODAY_SHOWN)}
                  onOpenTask={onOpen}
                  onOpenBook={onOpenBook}
                  onUndo={(id) => act({ id }, 'undo')}
                />
              ) : (
                <Hint style={{ marginTop: 0 }}>Nothing has happened yet today.</Hint>
              )}
              {today.more || today.entries.length > TODAY_SHOWN ? (
                <Pressable onPress={onActivity} hitSlop={8}>
                  <Text style={{ color: t.accent, marginTop: 8 }}>More today →</Text>
                </Pressable>
              ) : null}
            </View>
          ) : null
        }
        stickySectionHeadersEnabled={false}
        renderItem={({ item, section }) =>
          section.key === 'due' && isDoneToday(item) ? (
            <Pressable
              onPress={() => onOpen(item.id)}
              accessibilityLabel={`${item.title}, done today`}
              style={({ pressed }) => [
                styles.row,
                { backgroundColor: t.card, borderColor: t.line, borderLeftColor: t.muted, opacity: pressed ? 0.7 : 1 },
              ]}
            >
              <Text style={[styles.title, styles.doneTitle, { color: t.muted }]} numberOfLines={2}>
                {item.title}
              </Text>
              {item.can_undo ? (
                <Button
                  small
                  kind="ghost"
                  title="Undo"
                  busy={busyId === item.id && busyWhat === 'undo'}
                  disabled={busyId === item.id && busyWhat !== 'undo'}
                  onPress={() => act(item, 'undo')}
                />
              ) : null}
            </Pressable>
          ) : (
            <Pressable
              onPress={() => onOpen(item.id)}
              style={({ pressed }) => [
                styles.row,
                {
                  backgroundColor: item.status === 'due' || item.status === 'overdue' ? t.dueTint : t.card,
                  borderColor: t.line,
                  borderLeftColor: stripeColor(t, item),
                  opacity: pressed ? 0.7 : 1,
                },
              ]}
            >
              <View style={{ flex: 1 }}>
                <Text style={[styles.title, { color: t.fg }]} numberOfLines={2}>
                  {item.title}
                </Text>
                <Text style={{ color: t.muted, fontSize: 13 }} numberOfLines={1}>
                  {item.schedule}
                  {item.shared ? ` · ${item.assignee_name || 'Family'}` : ''}
                </Text>
                {item.books?.length ? (
                  <View style={styles.inBooks} accessibilityLabel={`In task lists: ${item.books.map((b) => b.name).join(', ')}`}>
                    <BookIcon color={t.accent} size={12} />
                    <Text style={{ color: t.accent, fontSize: 13, flexShrink: 1 }} numberOfLines={1}>
                      {item.books.map((b) => b.name).join(', ')}
                    </Text>
                  </View>
                ) : null}
                <HorizonChip horizon={item.horizon} />
                <Text
                  style={{
                    color: statusColor(t, item.status),
                    fontSize: 13,
                    marginTop: 2,
                  }}
                >
                  {`${relative(item.due_at)} · ${when(item.due_at, item.timezone)}`}
                </Text>
              </View>
              {item.due_at ? (
                <View style={styles.actions}>
                  <Button
                    small
                    kind={item.status === 'upcoming' ? 'ghost' : 'primary'}
                    title="Done"
                    busy={busyId === item.id && busyWhat === 'done'}
                    disabled={busyId === item.id && busyWhat !== 'done'}
                    onPress={() => act(item, 'done')}
                  />
                  {item.status === 'upcoming' ? (
                    <PauseMenu
                      small
                      busy={busyId === item.id && busyWhat === 'pause'}
                      disabled={busyId === item.id && busyWhat !== 'pause'}
                      onPause={(p) => pause(item, p)}
                    />
                  ) : (
                    <>
                      {item.can_postpone ? (
                        <Button
                          small
                          kind="ghost"
                          title="Tomorrow"
                          busy={busyId === item.id && busyWhat === 'postpone'}
                          disabled={busyId === item.id && busyWhat !== 'postpone'}
                          onPress={() => act(item, 'postpone')}
                        />
                      ) : null}
                      <Button
                        small
                        kind="ghost"
                        title="Skip"
                        busy={busyId === item.id && busyWhat === 'skip'}
                        disabled={busyId === item.id && busyWhat !== 'skip'}
                        onPress={() => act(item, 'skip')}
                      />
                    </>
                  )}
                </View>
              ) : null}
            </Pressable>
          )
        }
      />
      <Pressable
        accessibilityRole="button"
        accessibilityLabel="New task"
        onPress={onNew}
        style={({ pressed }) => [styles.fab, { backgroundColor: t.accent, opacity: pressed ? 0.8 : 1 }]}
      >
        <Text style={[styles.fabText, { color: t.onAccent }]}>+</Text>
      </Pressable>
    </View>
  );
}

const styles = StyleSheet.create({
  list: { padding: 14, paddingBottom: 100 },
  headerLinks: { flexDirection: 'row', gap: 18 },
  todayHead: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', marginBottom: 6 },
  banner: { padding: 10, borderRadius: 8, marginBottom: 10, overflow: 'hidden' },
  section: { fontSize: 15, fontWeight: '700', marginTop: 10, marginBottom: 8 },
  actions: { gap: 6 },
  inBooks: { flexDirection: 'row', alignItems: 'center', marginTop: 2 },
  row: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 10,
    padding: 12,
    borderRadius: 10,
    borderWidth: StyleSheet.hairlineWidth,
    borderLeftWidth: 5,
    marginBottom: 8,
  },
  title: { fontSize: 16, fontWeight: '600' },
  doneTitle: { flex: 1, fontWeight: '400', textDecorationLine: 'line-through' },
  empty: { alignItems: 'center', marginTop: 60 },
  fab: {
    position: 'absolute',
    right: 20,
    bottom: 28,
    width: 58,
    height: 58,
    borderRadius: 29,
    alignItems: 'center',
    justifyContent: 'center',
    elevation: 4,
    shadowColor: '#000',
    shadowOpacity: 0.2,
    shadowRadius: 6,
    shadowOffset: { width: 0, height: 3 },
  },
  fabText: { fontSize: 30, lineHeight: 34, fontWeight: '400' },
});
