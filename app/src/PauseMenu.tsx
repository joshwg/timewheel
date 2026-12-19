// PauseMenu is a Pause button that asks how long: for a week, a month or a
// year, until I resume it, or until a date (picked on a calendar), as the
// website's pause menu does. onPause gets the choice; the server works out
// the end in the task's time zone.
import DateTimePicker, { DateTimePickerAndroid } from '@react-native-community/datetimepicker';
import React, { useState } from 'react';
import { Modal, Platform, Pressable, StyleSheet, Text, View, type ViewStyle } from 'react-native';

import type { PauseFor } from './api';
import { isoDate } from './format';
import { useTheme } from './theme';
import { Button } from './ui';

const CHOICES: { label: string; pause: PauseFor }[] = [
  { label: 'For a week', pause: { for: 'week' } },
  { label: 'For a month', pause: { for: 'month' } },
  { label: 'For a year', pause: { for: 'year' } },
  { label: 'Until I resume it', pause: { for: 'forever' } },
];

const tomorrow = () => {
  const d = new Date();
  d.setDate(d.getDate() + 1);
  return d;
};

type Props = {
  title?: string; // the button's: "Pause", "Pause all", "Change pause"
  onPause: (pause: PauseFor) => void;
  busy?: boolean;
  disabled?: boolean;
  small?: boolean;
  style?: ViewStyle; // the button's
};

export function PauseMenu({ title = 'Pause', onPause, busy, disabled, small, style }: Props) {
  const t = useTheme();
  const [open, setOpen] = useState(false);
  const [iosDate, setIosDate] = useState<Date | null>(null); // the date being picked on iOS
  const choose = (pause: PauseFor) => {
    setOpen(false);
    setIosDate(null);
    onPause(pause);
  };
  const pickDate = () => {
    if (Platform.OS === 'android') {
      setOpen(false);
      DateTimePickerAndroid.open({
        value: tomorrow(),
        minimumDate: tomorrow(),
        mode: 'date',
        onChange: (event, d) => {
          if (event.type === 'set' && d) onPause({ for: 'date', until: isoDate(d) });
        },
      });
    } else {
      setIosDate(tomorrow());
    }
  };
  return (
    <>
      <Button kind="ghost" small={small} title={title} busy={busy} disabled={disabled} style={style} onPress={() => setOpen(true)} />
      <Modal visible={open} transparent animationType="fade" onRequestClose={() => setOpen(false)}>
        <Pressable style={styles.backdrop} onPress={() => setOpen(false)}>
          <Pressable style={[styles.sheet, { backgroundColor: t.card, borderColor: t.line }]} onPress={() => {}}>
            <Text style={[styles.title, { color: t.fg }]}>{title}</Text>
            {CHOICES.map((c) => (
              <Pressable
                key={c.label}
                accessibilityRole="button"
                onPress={() => choose(c.pause)}
                style={({ pressed }) => [styles.row, { borderColor: t.line, opacity: pressed ? 0.6 : 1 }]}
              >
                <Text style={{ color: t.fg, fontSize: 16 }}>{c.label}</Text>
              </Pressable>
            ))}
            <Pressable
              accessibilityRole="button"
              onPress={pickDate}
              style={({ pressed }) => [styles.row, { borderColor: t.line, opacity: pressed ? 0.6 : 1 }]}
            >
              <Text style={{ color: t.fg, fontSize: 16 }}>Until a date…</Text>
            </Pressable>
            {iosDate ? (
              <View style={styles.ios}>
                <DateTimePicker
                  value={iosDate}
                  minimumDate={tomorrow()}
                  mode="date"
                  display="inline"
                  onChange={(_, d) => d && setIosDate(d)}
                />
                <Button title={`Pause until ${iosDate.toLocaleDateString()}`} onPress={() => choose({ for: 'date', until: isoDate(iosDate) })} />
              </View>
            ) : null}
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
  backdrop: { flex: 1, backgroundColor: 'rgba(0,0,0,0.4)', justifyContent: 'center', padding: 30 },
  sheet: { borderRadius: 12, borderWidth: 1, padding: 14 },
  title: { fontSize: 17, fontWeight: '700', marginBottom: 8 },
  row: { paddingVertical: 12, paddingHorizontal: 12, borderBottomWidth: StyleSheet.hairlineWidth },
  ios: { marginTop: 8, gap: 8 },
});
