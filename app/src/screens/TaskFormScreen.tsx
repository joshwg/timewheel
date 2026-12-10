// TaskFormScreen creates or edits a task: title, notes, when it repeats,
// follow-up reminders, and (in a family) sharing and who is notified.
import DateTimePicker, { DateTimePickerAndroid } from '@react-native-community/datetimepicker';
import React, { useState } from 'react';
import { KeyboardAvoidingView, Platform, Pressable, ScrollView, StyleSheet, Switch, Text, View } from 'react-native';

import type { Api, Me, Repeat, TaskDetail, TaskInput } from '../api';
import { clock24, deviceTimeZone, fromParts, isoDate, isoTime, prettyDate, prettyTime } from '../format';
import { useTheme } from '../theme';
import { Button, Card, Chip, ErrorText, Field, Header, Hint, Label } from '../ui';

const REPEATS: { value: Repeat; label: string; unit: string }[] = [
  { value: 'once', label: 'Once', unit: '' },
  { value: 'daily', label: 'Daily', unit: 'days' },
  { value: 'weekly', label: 'Weekly', unit: 'weeks' },
  { value: 'monthly', label: 'Monthly', unit: 'months' },
  { value: 'yearly', label: 'Yearly', unit: 'years' },
];
const WEEKDAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

// newInput is a new task's form: weekly on today's weekday at 9:00, with up
// to three daily follow-ups, shared when the user has a family.
export function newInput(me: Me | null): TaskInput {
  const now = new Date();
  return {
    title: '',
    notes: '',
    repeat: 'weekly',
    every: 1,
    weekdays: [now.getDay()],
    month_day: 0,
    month: 0,
    time: '09:00',
    start: isoDate(now),
    timezone: me?.user.timezone || deviceTimeZone(),
    shared: !!me?.family,
    assignee_id: 0,
    reminder_max: 3,
    reminder_interval_hours: 24,
    paused: false,
  };
}

type Props = {
  api: Api;
  me: Me | null;
  editing: TaskDetail | null; // null: a new task
  onBack: () => void;
  onSaved: (id: number) => void;
  onError: (err: unknown) => void;
};

export function TaskFormScreen({ api, me, editing, onBack, onSaved, onError }: Props) {
  const t = useTheme();
  const [form, setForm] = useState<TaskInput>(() =>
    editing ? { ...editing.task.input, weekdays: editing.task.input.weekdays ?? [] } : newInput(me)
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const set = <K extends keyof TaskInput>(key: K, value: TaskInput[K]) => setForm((f) => ({ ...f, [key]: value }));
  const num = (text: string) => parseInt(text.replace(/[^0-9-]/g, ''), 10) || 0;
  // Someone else's shared task stays shared: only its owner can make it private.
  const ownerOnly = !!editing && editing.task.shared && editing.task.owner_id !== me?.user.id;

  const pick = (mode: 'date' | 'time') => {
    const value = fromParts(form.start, form.time);
    DateTimePickerAndroid.open({
      value,
      mode,
      is24Hour: clock24(),
      onChange: (event, d) => {
        if (event.type !== 'set' || !d) return;
        if (mode === 'date') set('start', isoDate(d));
        else set('time', isoTime(d));
      },
    });
  };

  const save = async () => {
    setError('');
    setBusy(true);
    try {
      const res = editing ? await api.updateTask(editing.task.id, form) : await api.createTask(form);
      onSaved(res.task.id);
    } catch (err) {
      setError((err as Error).message);
      onError(err);
    } finally {
      setBusy(false);
    }
  };

  const unit = REPEATS.find((r) => r.value === form.repeat)?.unit ?? '';
  const weekdays = form.weekdays ?? [];

  return (
    <KeyboardAvoidingView style={{ flex: 1 }} behavior="padding">
      <Header title={editing ? 'Edit task' : 'New task'} onBack={onBack} />
      <ScrollView contentContainerStyle={styles.wrap} keyboardShouldPersistTaps="handled">
        <ErrorText>{error}</ErrorText>
        <Field label="Title" value={form.title} onChangeText={(v) => set('title', v)} maxLength={120} placeholder="e.g. Change the furnace filter" />
        <Field
          label="Notes"
          hint="Optional; included in notifications."
          value={form.notes}
          onChangeText={(v) => set('notes', v)}
          multiline
          maxLength={2000}
          style={{ minHeight: 70, textAlignVertical: 'top' }}
        />

        <Card>
          <Label>Repeat</Label>
          <View style={styles.wrapRow}>
            {REPEATS.map((r) => (
              <Chip key={r.value} label={r.label} on={form.repeat === r.value} onPress={() => set('repeat', r.value)} />
            ))}
          </View>

          {form.repeat !== 'once' ? (
            <View style={styles.inline}>
              <Text style={{ color: t.fg }}>Every</Text>
              <Field
                label=""
                value={String(form.every || '')}
                onChangeText={(v) => set('every', num(v))}
                keyboardType="number-pad"
                maxLength={3}
                style={styles.small}
              />
              <Text style={{ color: t.fg }}>{unit}</Text>
            </View>
          ) : null}

          {form.repeat === 'weekly' ? (
            <View style={styles.wrapRow}>
              {WEEKDAYS.map((d, i) => (
                <Chip
                  key={d}
                  label={d}
                  on={weekdays.includes(i)}
                  onPress={() => set('weekdays', weekdays.includes(i) ? weekdays.filter((x) => x !== i) : [...weekdays, i].sort())}
                />
              ))}
            </View>
          ) : null}

          {form.repeat === 'yearly' ? (
            <>
              <Label>Month</Label>
              <View style={styles.wrapRow}>
                <Chip label="Start's" on={form.month === 0} onPress={() => set('month', 0)} />
                {MONTHS.map((m, i) => (
                  <Chip key={m} label={m} on={form.month === i + 1} onPress={() => set('month', i + 1)} />
                ))}
              </View>
            </>
          ) : null}

          {form.repeat === 'monthly' || form.repeat === 'yearly' ? (
            <View style={styles.inline}>
              <Text style={{ color: t.fg }}>On day</Text>
              <Field
                label=""
                value={form.month_day > 0 ? String(form.month_day) : ''}
                placeholder={form.month_day === -1 ? 'last' : 'start'}
                onChangeText={(v) => set('month_day', Math.min(31, Math.max(0, num(v))))}
                keyboardType="number-pad"
                maxLength={2}
                style={styles.small}
              />
              <Chip label="Last day" on={form.month_day === -1} onPress={() => set('month_day', form.month_day === -1 ? 0 : -1)} />
            </View>
          ) : null}

          <View style={styles.pickers}>
            <View style={{ flex: 1 }}>
              <Label>{form.repeat === 'once' ? 'On' : 'Starting'}</Label>
              {Platform.OS === 'android' ? (
                <Pressable onPress={() => pick('date')} style={[styles.pickButton, { borderColor: t.line, backgroundColor: t.bg }]}>
                  <Text style={{ color: t.fg }}>{prettyDate(form.start)}</Text>
                </Pressable>
              ) : (
                <DateTimePicker
                  value={fromParts(form.start, form.time)}
                  mode="date"
                  display="compact"
                  onChange={(_, d) => d && set('start', isoDate(d))}
                  style={styles.iosPicker}
                />
              )}
            </View>
            <View>
              <Label>At</Label>
              {Platform.OS === 'android' ? (
                <Pressable onPress={() => pick('time')} style={[styles.pickButton, { borderColor: t.line, backgroundColor: t.bg }]}>
                  <Text style={{ color: t.fg }}>{prettyTime(form.time)}</Text>
                </Pressable>
              ) : (
                <DateTimePicker
                  value={fromParts(form.start, form.time)}
                  mode="time"
                  display="compact"
                  // iOS has no 24-hour switch; a locale that uses one gives it.
                  locale={clock24() ? 'en_GB' : undefined}
                  onChange={(_, d) => d && set('time', isoTime(d))}
                  style={styles.iosPicker}
                />
              )}
            </View>
          </View>
          <Field
            label="Time zone"
            value={form.timezone}
            onChangeText={(v) => set('timezone', v.trim())}
            autoCapitalize="none"
            autoCorrect={false}
            hint={form.timezone !== deviceTimeZone() ? `This phone is on ${deviceTimeZone()}.` : undefined}
          />
        </Card>

        <Card>
          <Label>Reminders</Label>
          <Hint style={{ marginTop: 0, marginBottom: 8 }}>
            You're notified when it comes due. If nobody marks it done, remind again:
          </Hint>
          <View style={styles.inline}>
            <Text style={{ color: t.fg }}>Up to</Text>
            <Field
              label=""
              value={String(form.reminder_max)}
              onChangeText={(v) => set('reminder_max', Math.min(10, num(v)))}
              keyboardType="number-pad"
              maxLength={2}
              style={styles.small}
            />
            <Text style={{ color: t.fg }}>more, every</Text>
            <Field
              label=""
              value={String(form.reminder_interval_hours || '')}
              onChangeText={(v) => set('reminder_interval_hours', num(v))}
              keyboardType="number-pad"
              maxLength={3}
              style={styles.small}
            />
            <Text style={{ color: t.fg }}>h</Text>
          </View>
        </Card>

        {me?.family ? (
          <Card>
            <View style={styles.switchRow}>
              <Text style={{ color: t.fg, flex: 1 }}>Share with {me.family.name}</Text>
              <Switch
                value={form.shared}
                disabled={ownerOnly}
                onValueChange={(v) => set('shared', v)}
                trackColor={{ true: t.accent }}
              />
            </View>
            {form.shared ? (
              <>
                <Label>Notify</Label>
                <View style={styles.wrapRow}>
                  <Chip label="Everyone" on={!form.assignee_id} onPress={() => set('assignee_id', 0)} />
                  {me.family.members.map((m) => (
                    <Chip key={m.id} label={m.name} on={form.assignee_id === m.id} onPress={() => set('assignee_id', m.id)} />
                  ))}
                </View>
              </>
            ) : null}
          </Card>
        ) : null}

        <View style={[styles.switchRow, { marginBottom: 16 }]}>
          <Text style={{ color: t.fg, flex: 1 }}>Paused (no notifications)</Text>
          <Switch value={form.paused} onValueChange={(v) => set('paused', v)} trackColor={{ true: t.accent }} />
        </View>
        <Button title={editing ? 'Save' : 'Create task'} onPress={save} busy={busy} />
        {editing ? <Hint style={{ marginTop: 8 }}>Saving restarts the current occurrence from the new schedule.</Hint> : null}
      </ScrollView>
    </KeyboardAvoidingView>
  );
}

const styles = StyleSheet.create({
  wrap: { padding: 14, paddingBottom: 40 },
  wrapRow: { flexDirection: 'row', flexWrap: 'wrap', marginBottom: 8 },
  inline: { flexDirection: 'row', alignItems: 'center', gap: 8, flexWrap: 'wrap' },
  small: { width: 64, textAlign: 'center' },
  pickers: { flexDirection: 'row', gap: 14, marginBottom: 14 },
  pickButton: { borderWidth: 1, borderRadius: 8, paddingHorizontal: 12, paddingVertical: 11 },
  iosPicker: { alignSelf: 'flex-start', marginLeft: -8 },
  switchRow: { flexDirection: 'row', alignItems: 'center', marginBottom: 8 },
});
