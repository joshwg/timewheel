// TimeSelect picks a time of day from a list: every TIME_STEP_MINUTES
// from 00:00 to 23:45, shown on the user's clock (6:30 PM or 18:30), as
// the website's task form does. A time between the steps (set before, or
// on the website) is listed in its place, so editing keeps it.
import React, { useState } from 'react';
import { FlatList, Modal, Pressable, StyleSheet, Text, View } from 'react-native';

import { TIME_STEP_MINUTES } from './config';
import { prettyTime } from './format';
import { useTheme } from './theme';
import { Button } from './ui';

const ROW = 46;

const hhmm = (m: number) => `${String(Math.floor(m / 60)).padStart(2, '0')}:${String(m % 60).padStart(2, '0')}`;

// timeChoices lists the day's times, with value among them.
export function timeChoices(value: string): string[] {
  const out: string[] = [];
  for (let m = 0; m < 24 * 60; m += TIME_STEP_MINUTES) out.push(hhmm(m));
  if (/^\d\d:\d\d$/.test(value) && !out.includes(value)) {
    out.push(value);
    out.sort();
  }
  return out;
}

export function TimeSelect({ value, onChange }: { value: string; onChange: (time: string) => void }) {
  const t = useTheme();
  const [open, setOpen] = useState(false);
  const choices = timeChoices(value);
  const at = Math.max(0, choices.indexOf(value));
  return (
    <>
      <Pressable
        accessibilityRole="button"
        accessibilityLabel={`Time: ${prettyTime(value)}. Change`}
        onPress={() => setOpen(true)}
        style={[styles.button, { borderColor: t.line, backgroundColor: t.bg }]}
      >
        <Text style={{ color: t.fg }}>{prettyTime(value)}</Text>
        <Text style={{ color: t.muted, marginLeft: 8 }}>▾</Text>
      </Pressable>
      <Modal visible={open} transparent animationType="fade" onRequestClose={() => setOpen(false)}>
        <Pressable style={styles.backdrop} onPress={() => setOpen(false)}>
          <Pressable style={[styles.sheet, { backgroundColor: t.card, borderColor: t.line }]} onPress={() => {}}>
            <Text style={[styles.title, { color: t.fg }]}>Time</Text>
            <FlatList
              data={choices}
              keyExtractor={(x) => x}
              initialScrollIndex={Math.max(0, at - 3)}
              getItemLayout={(_, i) => ({ length: ROW, offset: ROW * i, index: i })}
              style={{ maxHeight: ROW * 8 }}
              renderItem={({ item }) => {
                const on = item === value;
                return (
                  <Pressable
                    accessibilityRole="button"
                    accessibilityState={{ selected: on }}
                    onPress={() => {
                      onChange(item);
                      setOpen(false);
                    }}
                    style={({ pressed }) => [
                      styles.row,
                      { borderColor: t.line, backgroundColor: on ? t.accentTint : 'transparent', opacity: pressed ? 0.6 : 1 },
                    ]}
                  >
                    <Text style={{ color: on ? t.accent : t.fg, fontSize: 16, fontWeight: on ? '700' : '400' }}>{prettyTime(item)}</Text>
                  </Pressable>
                );
              }}
            />
            <View style={{ marginTop: 10 }}>
              <Button kind="ghost" small title="Cancel" onPress={() => setOpen(false)} />
            </View>
          </Pressable>
        </Pressable>
      </Modal>
    </>
  );
}

const styles = StyleSheet.create({
  button: { flexDirection: 'row', alignItems: 'center', borderWidth: 1, borderRadius: 8, paddingHorizontal: 12, paddingVertical: 10 },
  backdrop: { flex: 1, backgroundColor: 'rgba(0,0,0,0.4)', justifyContent: 'center', padding: 30 },
  sheet: { borderRadius: 12, borderWidth: 1, padding: 14 },
  title: { fontSize: 17, fontWeight: '700', marginBottom: 8 },
  row: { height: ROW, justifyContent: 'center', paddingHorizontal: 12, borderBottomWidth: StyleSheet.hairlineWidth },
});
