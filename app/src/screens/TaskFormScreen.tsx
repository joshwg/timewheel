// TaskFormScreen creates or edits a task: title, notes, when it repeats,
// follow-up reminders, and (in a family) sharing and who is notified.
import DateTimePicker, { DateTimePickerAndroid } from '@react-native-community/datetimepicker';
import React, { useEffect, useRef, useState } from 'react';
import { KeyboardAvoidingView, Platform, Pressable, ScrollView, StyleSheet, Switch, Text, View } from 'react-native';

import type { Api, Me, Repeat, TaskDetail, TaskInput } from '../api';
import { deviceTimeZone, fromParts, isoDate, prettyDate } from '../format';
import { loadNewTaskPrefs, type NewTaskPrefs, saveNewTaskPrefs } from '../storage';
import { fold } from '../filters';
import {
  cutNote,
  gapHours,
  type Interval,
  intervalMinutes,
  LIMITS,
  maxReminders,
  splitInterval,
  stepInterval,
  toUnit,
  UNITS,
} from '../reminders';
import { useTheme } from '../theme';
import { TimeSelect } from '../TimeSelect';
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
    reminder_interval_minutes: 24 * 60,
    paused: false,
  };
}

// prefsOf picks the settings a new task's form remembers.
function prefsOf(f: TaskInput): NewTaskPrefs {
  return {
    repeat: f.repeat,
    every: f.every,
    weekdays: f.weekdays ?? [],
    month_day: f.month_day,
    month: f.month,
    time: f.time,
    timezone: f.timezone,
    reminder_max: f.reminder_max,
    reminder_interval_minutes: f.reminder_interval_minutes,
    paused: f.paused,
  };
}

// withPrefs puts remembered settings into a new task's form, skipping any
// that don't make sense.
function withPrefs(f: TaskInput, p: NewTaskPrefs): TaskInput {
  const out = { ...f };
  if (REPEATS.some((r) => r.value === p.repeat)) out.repeat = p.repeat as Repeat;
  if (typeof p.every === 'number' && p.every >= 1) out.every = p.every;
  if (Array.isArray(p.weekdays)) out.weekdays = p.weekdays.filter((d) => Number.isInteger(d) && d >= 0 && d <= 6);
  if (typeof p.month_day === 'number') out.month_day = p.month_day;
  if (typeof p.month === 'number') out.month = p.month;
  if (typeof p.time === 'string' && /^\d\d:\d\d$/.test(p.time)) out.time = p.time;
  if (typeof p.timezone === 'string' && p.timezone) out.timezone = p.timezone;
  if (typeof p.reminder_max === 'number') out.reminder_max = p.reminder_max;
  const every = p.reminder_interval_minutes ?? (p.reminder_interval_hours ?? 0) * 60;
  if (intervalMinutes(splitInterval(every))) out.reminder_interval_minutes = every;
  if (typeof p.paused === 'boolean') out.paused = p.paused;
  return out;
}

// editInput is a saved task's form. The server also sends the reminder
// interval in hours for older versions of the app; sent back, it would
// count as a change of its own.
function editInput(task: TaskDetail['task']): TaskInput {
  const { reminder_interval_hours: _, ...input } = task.input as TaskInput & { reminder_interval_hours?: number };
  return { ...input, weekdays: input.weekdays ?? [] };
}

const UNCHANGED = 'No changes to save.';

// sameKey is a form's settings as one string, for telling whether an edit
// changed anything (weekdays in any order, the title's ends trimmed).
function sameKey(f: TaskInput): string {
  return JSON.stringify({ ...f, title: f.title.trim(), notes: f.notes.trim(), weekdays: [...(f.weekdays ?? [])].sort() });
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
    editing ? editInput(editing.task) : newInput(me)
  );
  // The task as it was opened: an edit can't be saved until it differs.
  const [opened] = useState(() => (editing ? sameKey(form) : ''));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const set = <K extends keyof TaskInput>(key: K, value: TaskInput[K]) => setForm((f) => ({ ...f, [key]: value }));

  // The follow-ups must fit before the task comes round again (see
  // reminders.ts): a count that doesn't is cut down, with a note saying so.
  // wanted is the count the user asked for: it comes back when the schedule
  // changes so that it fits again. Nothing is cut while the repeat or interval
  // field is empty mid-typing.
  const [wanted, setWanted] = useState(form.reminder_max);
  const gap = gapHours(form);
  // The time between reminders as typed; the form holds it in minutes, 0
  // while the count isn't one the unit allows.
  const [every, setEveryState] = useState<Interval>(() => splitInterval(form.reminder_interval_minutes));
  const setEvery = (v: Interval) => {
    setEveryState(v);
    set('reminder_interval_minutes', intervalMinutes(v));
  };
  const limits = LIMITS[every.unit];
  const minutes = form.reminder_interval_minutes;
  const fits = maxReminders(gap, minutes);
  const ready = (form.repeat === 'once' || form.every >= 1) && minutes > 0;
  const cutText = ready && wanted > fits ? cutNote(wanted, fits, minutes, gap) : '';
  useEffect(() => {
    if (!ready) return;
    const count = Math.min(wanted, fits);
    setForm((f) => (f.reminder_max === count ? f : { ...f, reminder_max: count }));
  }, [wanted, fits, ready]);

  // The titles of the other tasks the user sees (lower case): a title
  // already in use can't be saved (a task's own saved one may stay).
  const [taken, setTaken] = useState<Set<string>>(new Set());
  useEffect(() => {
    let live = true;
    api
      .tasks()
      .then((list) => {
        if (live) setTaken(new Set(list.filter((x) => x.id !== editing?.task.id).map((x) => fold(x.title))));
      })
      .catch(() => {}); // the server still checks
    return () => {
      live = false;
    };
  }, [api, editing]);
  const titleKey = fold(form.title);
  const clash = titleKey !== '' && titleKey !== fold(editing?.task.title ?? '') && taken.has(titleKey);
  // Save waits until the form is valid; problem says what's missing (the
  // server checks everything again).
  const problem = clash
    ? 'Another task already has this title.'
    : !form.title.trim()
      ? 'Give it a title.'
      : form.repeat !== 'once' && !(form.every >= 1)
        ? 'Repeat every must be at least 1.'
        : form.repeat === 'weekly' && !(form.weekdays ?? []).length
          ? 'Choose at least one day of the week.'
          : !form.timezone.trim()
            ? 'Choose a time zone.'
            : !form.reminder_interval_minutes
              ? `Time between reminders: ${limits.min} to ${limits.max} ${every.unit}${limits.step > 1 ? `, in steps of ${limits.step}` : ''}.`
              : editing && sameKey(form) === opened
                ? UNCHANGED
                : '';

  // A new task starts from the schedule, reminder and paused settings last
  // used on this phone, and remembers them as they change.
  const username = me?.user.username ?? '';
  const restored = useRef(!!editing);
  useEffect(() => {
    if (restored.current || !username) return;
    let live = true;
    loadNewTaskPrefs(username).then((p) => {
      if (!live) return;
      if (p) {
        const f = withPrefs(form, p);
        setForm((cur) => withPrefs(cur, p));
        setWanted(f.reminder_max);
        setEveryState(splitInterval(f.reminder_interval_minutes));
      }
      restored.current = true;
    });
    return () => {
      live = false;
    };
  }, [username]);
  useEffect(() => {
    if (editing || !username || !restored.current) return;
    saveNewTaskPrefs(username, prefsOf(form)).catch(() => {});
  }, [form, editing, username]);
  const num = (text: string) => parseInt(text.replace(/[^0-9-]/g, ''), 10) || 0;
  // Someone else's shared task stays shared: only its owner can make it private.
  const ownerOnly = !!editing && editing.task.shared && editing.task.owner_id !== me?.user.id;

  // pickDate opens Android's date picker (iOS shows its own inline).
  const pickDate = () => {
    DateTimePickerAndroid.open({
      value: fromParts(form.start, form.time),
      mode: 'date',
      onChange: (event, d) => {
        if (event.type === 'set' && d) set('start', isoDate(d));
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
        {clash ? (
          <Text style={{ color: t.err, marginTop: -8, marginBottom: 12 }}>
            There's already a task called “{form.title.trim()}”. Give this one a different name.
          </Text>
        ) : null}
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
                <Pressable onPress={pickDate} style={[styles.pickButton, { borderColor: t.line, backgroundColor: t.bg }]}>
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
              <TimeSelect value={form.time} onChange={(v) => set('time', v)} />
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
              onChangeText={(v) => {
                const n = Math.min(10, num(v));
                setWanted(n);
                set('reminder_max', n);
              }}
              keyboardType="number-pad"
              maxLength={2}
              style={styles.small}
            />
            <Text style={{ color: t.fg }}>more times, every</Text>
          </View>
          <View style={styles.inline}>
            <Step label="Less time between reminders" sign="−" off={every.count === limits.min} onPress={() => setEvery(stepInterval(every, -1))} />
            <Field
              label=""
              accessibilityLabel={`Time between reminders, in ${every.unit}`}
              value={String(every.count || '')}
              onChangeText={(v) => setEvery({ ...every, count: Math.min(limits.max, Math.max(0, num(v))) })}
              keyboardType="number-pad"
              maxLength={3}
              style={styles.small}
            />
            <Step label="More time between reminders" sign="+" off={every.count >= limits.max} onPress={() => setEvery(stepInterval(every, 1))} />
          </View>
          <View style={styles.wrapRow}>
            {UNITS.map((u) => (
              <Chip key={u} label={u} on={every.unit === u} onPress={() => setEvery(toUnit(every, u))} />
            ))}
          </View>
          {cutText ? (
            <Text accessibilityRole="alert" style={[styles.cut, { backgroundColor: t.dueTint, borderLeftColor: t.due, color: t.fg }]}>
              {cutText}
            </Text>
          ) : null}
          <Hint style={{ marginBottom: 0 }}>
            If it's still not done one interval after the last reminder, or when the next one comes round, it's marked missed and everyone it's for
            is told. With no reminders it stays due until the next one comes round; a one-time task stays due until it's done.
          </Hint>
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
        <Button title={editing ? 'Save' : 'Create task'} onPress={save} busy={busy} disabled={problem !== ''} />
        {problem && !clash ? <Hint style={{ marginTop: 8, color: problem === UNCHANGED ? t.muted : t.due }}>{problem}</Hint> : null}
        {editing ? <Hint style={{ marginTop: 8 }}>Saving restarts the current occurrence from the new schedule.</Hint> : null}
      </ScrollView>
    </KeyboardAvoidingView>
  );
}

// Step is a − or + button beside a count.
function Step({ label, sign, off, onPress }: { label: string; sign: string; off: boolean; onPress: () => void }) {
  const t = useTheme();
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityLabel={label}
      accessibilityState={{ disabled: off }}
      disabled={off}
      onPress={onPress}
      style={({ pressed }) => [styles.step, { borderColor: t.accent, opacity: off ? 0.4 : pressed ? 0.6 : 1 }]}
    >
      <Text style={{ color: t.accent, fontSize: 22, lineHeight: 26 }}>{sign}</Text>
    </Pressable>
  );
}

const styles = StyleSheet.create({
  step: { width: 44, height: 44, borderWidth: 1, borderRadius: 8, alignItems: 'center', justifyContent: 'center' },
  cut: { marginTop: 8, padding: 8, borderLeftWidth: 4, borderRadius: 6, overflow: 'hidden' },
  wrap: { padding: 14, paddingBottom: 40 },
  wrapRow: { flexDirection: 'row', flexWrap: 'wrap', marginBottom: 8 },
  inline: { flexDirection: 'row', alignItems: 'center', gap: 8, flexWrap: 'wrap' },
  small: { width: 64, textAlign: 'center' },
  pickers: { flexDirection: 'row', gap: 14, marginBottom: 14 },
  pickButton: { borderWidth: 1, borderRadius: 8, paddingHorizontal: 12, paddingVertical: 11 },
  iosPicker: { alignSelf: 'flex-start', marginLeft: -8 },
  switchRow: { flexDirection: 'row', alignItems: 'center', marginBottom: 8 },
});
