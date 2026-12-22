// AboutScreen: the app's and the server's versions, and whether the app is
// behind.
import React, { useState } from 'react';
import { Platform, ScrollView, StyleSheet, Text, View } from 'react-native';

import type { Me } from '../api';
import { APP_BUILD, APP_VERSION } from '../appVersion';
import { useTheme } from '../theme';
import { Button, Card, ErrorText, Header, Hint } from '../ui';
import { downloadUpdate, updateFor } from '../update';

type Props = { server: string; me: Me | null; onBack: () => void };

export function AboutScreen({ server, me, onBack }: Props) {
  const t = useTheme();
  const [error, setError] = useState('');
  const update = updateFor(me);
  const serverVersion = me?.server_version ?? '';
  const rows: [string, string][] = [
    ['App version', APP_VERSION || 'unknown'],
    ['App build', APP_BUILD || '—'],
    ['Server version', serverVersion || 'not known yet'],
    ['Server', server],
    ['Phone', `${Platform.OS === 'ios' ? 'iOS' : Platform.OS === 'android' ? 'Android API' : Platform.OS} ${Platform.Version ?? ''}`.trim()],
  ];
  return (
    <View style={{ flex: 1 }}>
      <Header title="About" onBack={onBack} />
      <ScrollView contentContainerStyle={styles.wrap}>
        <Card>
          <Text style={[styles.name, { color: t.fg }]}>Timewheel</Text>
          <Hint style={{ marginTop: 0, marginBottom: 10 }}>Recurring reminders for families.</Hint>
          {rows.map(([label, value]) => (
            <View key={label} style={[styles.row, { borderColor: t.line }]}>
              <Text style={{ color: t.muted }}>{label}</Text>
              <Text style={[styles.value, { color: t.fg }]} selectable>
                {value}
              </Text>
            </View>
          ))}
          {update ? (
            <Text style={{ color: t.due, marginTop: 12, marginBottom: 10 }}>
              Version {update.version} is out, newer than this app.{update.canDownload ? '' : " Install it to get what's new."}
            </Text>
          ) : null}
          {update?.canDownload ? (
            <>
              <Button title="Update app" onPress={() => downloadUpdate(server).catch(() => setError("Couldn't open the download."))} />
              <Hint style={{ marginTop: 8 }}>
                Your browser downloads it; open the file to install. The first time, Android asks you to allow installs from the browser. You stay signed in.
              </Hint>
            </>
          ) : null}
          <ErrorText>{error}</ErrorText>
        </Card>
      </ScrollView>
    </View>
  );
}

const styles = StyleSheet.create({
  wrap: { padding: 14, paddingBottom: 40 },
  name: { fontSize: 20, fontWeight: '700' },
  row: { flexDirection: 'row', justifyContent: 'space-between', gap: 16, paddingVertical: 9, borderTopWidth: StyleSheet.hairlineWidth },
  value: { flexShrink: 1, textAlign: 'right' },
});
