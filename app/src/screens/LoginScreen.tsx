// LoginScreen signs the phone in with the username and password an
// administrator gave out; the server returns a device token kept in the
// secure store.
import Constants from 'expo-constants';
import * as Device from 'expo-device';
import React, { useEffect, useRef, useState } from 'react';
import { Keyboard, KeyboardAvoidingView, Platform, ScrollView, StyleSheet, Text, View } from 'react-native';

import { login, normalizeUrl } from '../api';
import { lastServer, type Session } from '../storage';
import { useTheme } from '../theme';
import { Button, Card, ErrorText, Field, Hint, PasswordField } from '../ui';

export function LoginScreen({ onLoggedIn, notice }: { onLoggedIn: (s: Session) => void; notice?: string }) {
  const t = useTheme();
  const [server, setServer] = useState<string>(Constants.expoConfig?.extra?.defaultServerUrl ?? '');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    lastServer().then((s) => s && setServer(s));
  }, []);

  // When the keyboard opens, scroll to the bottom of the form so the
  // password field and the Log in button sit just above it.
  const scroller = useRef<ScrollView>(null);
  useEffect(() => {
    const sub = Keyboard.addListener('keyboardDidShow', () => scroller.current?.scrollToEnd({ animated: true }));
    return () => sub.remove();
  }, []);

  const submit = async () => {
    setError('');
    const url = normalizeUrl(server);
    if (!url || !username.trim() || !password) {
      setError('Fill in the server address, your username and your password.');
      return;
    }
    setBusy(true);
    try {
      const deviceName = Device.deviceName || Device.modelName || 'Phone';
      const res = await login(url, username.trim(), password, deviceName, Platform.OS);
      onLoggedIn({ server: url, token: res.token, username: res.user.username });
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <KeyboardAvoidingView style={{ flex: 1 }} behavior="padding">
      <ScrollView ref={scroller} contentContainerStyle={styles.wrap} keyboardShouldPersistTaps="handled">
        <View style={styles.brand}>
          <Text style={[styles.logo, { color: t.accent }]}>◷</Text>
          <Text style={[styles.title, { color: t.fg }]}>Timewheel</Text>
          <Text style={{ color: t.muted }}>Recurring reminders for the family</Text>
        </View>
        <Card>
          {notice ? <Hint style={{ marginTop: 0, marginBottom: 12 }}>{notice}</Hint> : null}
          <ErrorText>{error}</ErrorText>
          <Field
            label="Server"
            value={server}
            onChangeText={setServer}
            placeholder="timewheel.example.com"
            autoCapitalize="none"
            autoCorrect={false}
            keyboardType="url"
            textContentType="URL"
          />
          <Field
            label="Username"
            value={username}
            onChangeText={setUsername}
            autoCapitalize="none"
            autoCorrect={false}
            textContentType="username"
            autoComplete="username"
          />
          <PasswordField
            label="Password"
            value={password}
            onChangeText={setPassword}
            textContentType="password"
            autoComplete="current-password"
            onSubmitEditing={submit}
            returnKeyType="go"
          />
          <Button title="Log in" onPress={submit} busy={busy} disabled={!server.trim() || !username.trim() || !password} />
          <Hint style={{ marginTop: 12 }}>Accounts are created by your Timewheel administrator.</Hint>
        </Card>
      </ScrollView>
    </KeyboardAvoidingView>
  );
}

const styles = StyleSheet.create({
  wrap: { flexGrow: 1, justifyContent: 'center', padding: 20 },
  brand: { alignItems: 'center', marginBottom: 24 },
  logo: { fontSize: 56, lineHeight: 64 },
  title: { fontSize: 28, fontWeight: '700' },
});
