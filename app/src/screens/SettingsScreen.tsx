// SettingsScreen: the user's name, email, time zone and notification
// choices (saved on the server), push status on this phone, a test
// notification, the PIN and biometrics, and signing out.
import React, { useEffect, useRef, useState } from 'react';
import { KeyboardAvoidingView, ScrollView, StyleSheet, Switch, Text, View } from 'react-native';

import type { Api, Me } from '../api';
import { deviceTimeZone } from '../format';
import { type PushStatus, registerForPush } from '../notifications';
import { biometricEnabled, setBiometricEnabled } from '../storage';
import { useTheme } from '../theme';
import { Button, Card, ErrorText, Field, Header, Hint, Label } from '../ui';
import { canUseBiometrics } from './PinScreen';

type Props = {
  api: Api;
  me: Me | null;
  onMe: (me: Me) => void;
  onBack: () => void;
  onChangePin: () => void;
  onAbout: () => void;
  onSignOut: () => void;
  onError: (err: unknown) => void;
};

export function SettingsScreen({ api, me, onMe, onBack, onChangePin, onAbout, onSignOut, onError }: Props) {
  const t = useTheme();
  const u = me?.user;
  const [name, setName] = useState(u?.display_name ?? '');
  const [email, setEmail] = useState(u?.email ?? '');
  const [tz, setTz] = useState(u?.timezone ?? deviceTimeZone());
  const [push, setPush] = useState(u?.notify_push ?? true);
  const [mail, setMail] = useState(u?.notify_email ?? true);
  const [h24, setH24] = useState(u?.clock24 ?? false);
  const syncedMe = useRef(!!u);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const [pushState, setPushState] = useState<{ status: PushStatus; detail?: string } | null>(null);
  const [bioAvail, setBioAvail] = useState(false);
  const [bioOn, setBioOn] = useState(false);

  useEffect(() => {
    if (syncedMe.current || !u) return;
    syncedMe.current = true;
    setName(u.display_name);
    setEmail(u.email);
    setTz(u.timezone);
    setPush(u.notify_push);
    setMail(u.notify_email);
    setH24(u.clock24);
  }, [u]);

  useEffect(() => {
    canUseBiometrics().then(setBioAvail);
    biometricEnabled().then(setBioOn);
    registerForPush(api).then(setPushState);
  }, [api]);

  const run = async (what: string, fn: () => Promise<string | void>) => {
    setBusy(what);
    setError('');
    setMessage('');
    try {
      const msg = await fn();
      if (msg) setMessage(msg);
    } catch (err) {
      setError((err as Error).message);
      onError(err);
    } finally {
      setBusy('');
    }
  };

  // Save waits for a usable email (or none) and a time zone; the server
  // checks again.
  const problem =
    email.trim() !== '' && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())
      ? "That email address doesn't look right."
      : !tz.trim()
        ? 'Choose a time zone.'
        : '';

  const save = () =>
    run('save', async () => {
      onMe(await api.updateMe({ display_name: name, email, timezone: tz, notify_push: push, notify_email: mail, clock24: h24 }));
      return 'Saved.';
    });

  const test = () => run('test', async () => `Test sent — ${(await api.testNotification()).result}`);

  const pushText =
    pushState === null
      ? 'Checking…'
      : pushState.status === 'on'
        ? 'On for this phone.'
        : (pushState.detail ?? pushState.status);

  return (
    <KeyboardAvoidingView style={{ flex: 1 }} behavior="padding">
      <Header title="Settings" onBack={onBack} />
      <ScrollView contentContainerStyle={styles.wrap} keyboardShouldPersistTaps="handled">
        <ErrorText>{error}</ErrorText>
        {message ? <Text style={[styles.msg, { color: t.ok, backgroundColor: t.accentTint }]}>{message}</Text> : null}
        <Card>
          <Hint style={{ marginTop: 0, marginBottom: 10 }}>
            Signed in as {u?.username}
            {me?.family ? ` · ${me.family.name}` : ''} on {api.server}
          </Hint>
          <Field label="Name" value={name} onChangeText={setName} maxLength={60} />
          <Field label="Email" value={email} onChangeText={setEmail} keyboardType="email-address" autoCapitalize="none" autoCorrect={false} />
          <Field
            label="Time zone"
            value={tz}
            onChangeText={(v) => setTz(v.trim())}
            autoCapitalize="none"
            autoCorrect={false}
            hint={tz !== deviceTimeZone() ? `This phone is on ${deviceTimeZone()}.` : undefined}
          />
          <Toggle label="Push notifications" value={push} onChange={setPush} />
          <Toggle label="Email reminders" value={mail} onChange={setMail} />
          <Toggle label="24-hour clock (18:30, not 6:30 PM)" value={h24} onChange={setH24} />
          <Button title="Save" onPress={save} busy={busy === 'save'} disabled={!u || problem !== ''} />
          {problem ? <Hint style={{ marginTop: 8, color: t.due }}>{problem}</Hint> : null}
        </Card>

        <Card>
          <Label>Notifications on this phone</Label>
          <Hint style={{ marginTop: 0, marginBottom: 10 }}>{pushText}</Hint>
          <View style={styles.row}>
            {pushState?.status !== 'on' ? (
              <Button kind="ghost" title="Try again" onPress={() => registerForPush(api).then(setPushState)} />
            ) : null}
            <Button kind="ghost" title="Send a test" onPress={test} busy={busy === 'test'} />
          </View>
        </Card>

        <Card>
          <Label>Lock</Label>
          {bioAvail ? (
            <Toggle
              label="Unlock with fingerprint or face"
              value={bioOn}
              onChange={(v) => {
                setBioOn(v);
                setBiometricEnabled(v);
              }}
            />
          ) : null}
          <Button kind="ghost" title="Change PIN" onPress={onChangePin} />
        </Card>

        <Button kind="ghost" title="About Timewheel" onPress={onAbout} style={{ marginBottom: 12 }} />
        <Button kind="danger" title="Sign out of this phone" onPress={onSignOut} />
      </ScrollView>
    </KeyboardAvoidingView>
  );
}

function Toggle({ label, value, onChange }: { label: string; value: boolean; onChange: (v: boolean) => void }) {
  const t = useTheme();
  return (
    <View style={styles.toggle}>
      <Text style={{ color: t.fg, flex: 1 }}>{label}</Text>
      <Switch value={value} onValueChange={onChange} trackColor={{ true: t.accent }} />
    </View>
  );
}

const styles = StyleSheet.create({
  wrap: { padding: 14, paddingBottom: 40 },
  msg: { padding: 10, borderRadius: 8, marginBottom: 12, overflow: 'hidden' },
  row: { flexDirection: 'row', gap: 10 },
  toggle: { flexDirection: 'row', alignItems: 'center', marginBottom: 12 },
});
