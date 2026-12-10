// TaskDetailScreen shows one task: its schedule, Done/Skip with an
// optional note, pause, edit, delete, and its history.
import React, { useCallback, useEffect, useState } from 'react';
import { Alert, Pressable, RefreshControl, ScrollView, StyleSheet, Text, View } from 'react-native';

import type { Api, TaskDetail } from '../api';
import { relative, when } from '../format';
import { dismissTask } from '../notifications';
import { useTheme } from '../theme';
import { Button, Card, ErrorText, Field, Header, Hint, statusColor } from '../ui';

type Props = {
  api: Api;
  id: number;
  onBack: () => void;
  onEdit: (detail: TaskDetail) => void;
  onChanged: () => void;
  onError: (err: unknown) => void;
};

export function TaskDetailScreen({ api, id, onBack, onEdit, onChanged, onError }: Props) {
  const t = useTheme();
  const [detail, setDetail] = useState<TaskDetail | null>(null);
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    try {
      setDetail(await api.task(id));
      setError('');
    } catch (err) {
      setError((err as Error).message);
      onError(err);
    }
  }, [api, id, onError]);

  useEffect(() => {
    load();
  }, [load]);

  const act = async (name: string, fn: () => Promise<TaskDetail | void>) => {
    setBusy(name);
    setError('');
    try {
      const res = await fn();
      if (res) setDetail(res);
      setNote('');
      dismissTask(id).catch(() => {});
      onChanged();
    } catch (err) {
      setError((err as Error).message);
      onError(err);
    } finally {
      setBusy('');
    }
  };

  const confirmDelete = () =>
    Alert.alert('Delete task?', `Delete “${detail?.task.title}” and its history? This can't be undone.`, [
      { text: 'Cancel', style: 'cancel' },
      {
        text: 'Delete',
        style: 'destructive',
        onPress: () =>
          act('delete', async () => {
            await api.deleteTask(id);
            onBack();
          }),
      },
    ]);

  const task = detail?.task;
  const active = task && task.due_at && task.status !== 'paused';

  return (
    <View style={{ flex: 1 }}>
      <Header
        title={task?.title ?? 'Task'}
        onBack={onBack}
        right={
          detail ? (
            <Pressable accessibilityRole="button" onPress={() => onEdit(detail)} hitSlop={12}>
              <Text style={{ color: t.accent, fontSize: 16 }}>Edit</Text>
            </Pressable>
          ) : null
        }
      />
      <ScrollView
        contentContainerStyle={styles.wrap}
        keyboardShouldPersistTaps="handled"
        refreshControl={<RefreshControl refreshing={false} onRefresh={load} tintColor={t.accent} />}
      >
        <ErrorText>{error}</ErrorText>
        {!task ? (
          <Hint>Loading…</Hint>
        ) : (
          <>
            <Card>
              <Text style={[styles.status, { color: statusColor(t, task.status) }]}>{task.status.toUpperCase()}</Text>
              <Fact label="Schedule" value={`${task.schedule} (${task.timezone})`} />
              <Fact
                label={task.status === 'due' ? 'Due since' : 'Next due'}
                value={task.due_at ? `${when(task.due_at, task.timezone)} · ${relative(task.due_at)}` : '—'}
              />
              <Fact
                label="Reminders"
                value={
                  task.input.reminder_max
                    ? `Up to ${task.input.reminder_max} more, every ${task.input.reminder_interval_hours} h` +
                      (task.notified_at ? ` (${task.reminders_sent} sent)` : '')
                    : 'Just the one notification'
                }
              />
              <Fact
                label="Who"
                value={
                  task.shared
                    ? `Shared with ${task.family_name}${task.assignee_name ? `, assigned to ${task.assignee_name}` : ', everyone notified'}`
                    : 'Private'
                }
              />
              {task.notes ? <Text style={[styles.notes, { color: t.fg, borderColor: t.line }]}>{task.notes}</Text> : null}
            </Card>

            {active ? (
              <Card>
                <Field label="Note (optional)" value={note} onChangeText={setNote} placeholder="e.g. used the new filter" maxLength={500} />
                <View style={styles.row}>
                  <Button
                    title="Mark done"
                    busy={busy === 'done'}
                    onPress={() => act('done', () => api.complete(id, note))}
                    style={{ flex: 1 }}
                  />
                  <Button
                    kind="ghost"
                    title="Skip"
                    busy={busy === 'skip'}
                    onPress={() => act('skip', () => api.skip(id, note))}
                  />
                </View>
              </Card>
            ) : null}

            <View style={styles.row}>
              {task.status === 'paused' ? (
                <Button kind="ghost" title="Resume" busy={busy === 'pause'} onPress={() => act('pause', () => api.setPaused(id, false))} />
              ) : task.due_at ? (
                <Button kind="ghost" title="Pause" busy={busy === 'pause'} onPress={() => act('pause', () => api.setPaused(id, true))} />
              ) : null}
              {task.can_delete ? <Button kind="danger" title="Delete" busy={busy === 'delete'} onPress={confirmDelete} /> : null}
            </View>

            <Text style={[styles.h2, { color: t.fg }]}>History</Text>
            {detail!.events.map((e, i) => (
              <View key={i} style={[styles.event, { borderColor: t.line }]}>
                <Text style={[styles.kind, { color: e.kind === 'completed' ? t.ok : e.kind === 'missed' || e.kind === 'skipped' ? t.due : t.fg }]}>
                  {e.kind}
                </Text>
                <View style={{ flex: 1 }}>
                  <Text style={{ color: t.fg }}>
                    {e.user_name}
                    {e.due_at ? <Text style={{ color: t.muted }}> for {when(e.due_at, task.timezone)}</Text> : null}
                  </Text>
                  {e.note ? <Text style={{ color: t.muted }}>{e.note}</Text> : null}
                  <Text style={{ color: t.muted, fontSize: 12 }}>{when(e.at, task.timezone)}</Text>
                </View>
              </View>
            ))}
          </>
        )}
      </ScrollView>
    </View>
  );
}

function Fact({ label, value }: { label: string; value: string }) {
  const t = useTheme();
  return (
    <View style={styles.fact}>
      <Text style={{ color: t.muted, width: 92 }}>{label}</Text>
      <Text style={{ color: t.fg, flex: 1 }}>{value}</Text>
    </View>
  );
}

const styles = StyleSheet.create({
  wrap: { padding: 14, paddingBottom: 40 },
  status: { fontWeight: '700', fontSize: 12, letterSpacing: 1, marginBottom: 8 },
  fact: { flexDirection: 'row', marginBottom: 6 },
  notes: { marginTop: 8, paddingTop: 8, borderTopWidth: StyleSheet.hairlineWidth },
  row: { flexDirection: 'row', gap: 10, marginBottom: 14 },
  h2: { fontSize: 17, fontWeight: '700', marginTop: 6, marginBottom: 6 },
  event: { flexDirection: 'row', gap: 10, paddingVertical: 8, borderBottomWidth: StyleSheet.hairlineWidth },
  kind: { width: 86, fontWeight: '600', textTransform: 'capitalize' },
});
