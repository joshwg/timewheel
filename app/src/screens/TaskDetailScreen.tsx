// TaskDetailScreen shows one task: its schedule, Done / Tomorrow / Skip
// with an optional note, the recipe books it is in (to add it to more, or
// take it out), pause, edit, delete, and its history.
import React, { useCallback, useEffect, useState } from 'react';
import { Alert, Pressable, RefreshControl, ScrollView, StyleSheet, Text, View } from 'react-native';

import type { Api, Book, PauseFor, TaskDetail } from '../api';
import { pausedText, relative, when } from '../format';
import { PauseMenu } from '../PauseMenu';
import { dismissTask } from '../notifications';
import { addToBookAsking } from '../bookAdd';
import { intervalText } from '../reminders';
import { useTheme } from '../theme';
import { BookIcon, Button, Card, ErrorText, Field, Header, Hint, Label, statusColor } from '../ui';

type Props = {
  api: Api;
  id: number;
  onBack: () => void;
  onEdit: (detail: TaskDetail) => void;
  onOpenBook: (id: number) => void;
  onChanged: () => void;
  onError: (err: unknown) => void;
};

export function TaskDetailScreen({ api, id, onBack, onEdit, onOpenBook, onChanged, onError }: Props) {
  const t = useTheme();
  const [detail, setDetail] = useState<TaskDetail | null>(null);
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');

  // The user's recipe books (null until loaded, or on an older server),
  // and whether the list of those to add it to is open.
  const [myBooks, setMyBooks] = useState<Book[] | null>(null);
  const [picking, setPicking] = useState(false);

  const load = useCallback(async () => {
    try {
      const [d, books] = await Promise.all([api.task(id), api.books().catch(() => null)]);
      setDetail(d);
      setMyBooks(books ? books.mine : null);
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
  const inBooks = task?.books ?? [];
  const addable = (myBooks ?? []).filter((b) => !inBooks.some((x) => x.id === b.id));

  // inBook adds the task to a book or takes it out, then reloads.
  const inBook = async (what: string, fn: () => Promise<unknown>) => {
    setBusy(what);
    setError('');
    try {
      await fn();
      setPicking(false);
      await load();
      onChanged();
    } catch (err) {
      setError((err as Error).message);
      onError(err);
    } finally {
      setBusy('');
    }
  };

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
              <Text style={[styles.status, { color: statusColor(t, task.status) }]}>
                {task.status === 'paused' ? pausedText(task.paused_until, task.timezone).toUpperCase() : task.status.toUpperCase()}
              </Text>
              <Fact label="Schedule" value={`${task.schedule} (${task.timezone})`} />
              <Fact
                label={task.status === 'due' ? 'Due since' : 'Next due'}
                value={task.due_at ? `${when(task.due_at, task.timezone)} · ${relative(task.due_at)}` : '—'}
              />
              <Fact
                label="Reminders"
                value={
                  task.input.reminder_max
                    ? `Up to ${task.input.reminder_max} more, every ${intervalText(task.input.reminder_interval_minutes)}` +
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
                </View>
                <View style={styles.row}>
                  {task.can_postpone ? (
                    <Button
                      kind="ghost"
                      title="Do tomorrow"
                      busy={busy === 'postpone'}
                      onPress={() => act('postpone', () => api.postpone(id, note))}
                      style={{ flex: 1 }}
                    />
                  ) : null}
                  <Button
                    kind="ghost"
                    title="Skip (not doing it)"
                    busy={busy === 'skip'}
                    onPress={() => act('skip', () => api.skip(id, note))}
                    style={{ flex: 1 }}
                  />
                </View>
              </Card>
            ) : null}

            <View style={styles.row}>
              {task.status === 'paused' ? (
                <>
                  <Button kind="ghost" title="Resume" busy={busy === 'pause'} onPress={() => act('pause', () => api.setPaused(id, false))} />
                  <PauseMenu title="Change pause" busy={busy === 'repause'} onPause={(p: PauseFor) => act('repause', () => api.setPaused(id, true, p))} />
                </>
              ) : task.due_at ? (
                <PauseMenu busy={busy === 'pause'} onPause={(p: PauseFor) => act('pause', () => api.setPaused(id, true, p))} />
              ) : null}
              {task.can_delete ? <Button kind="danger" title="Delete" busy={busy === 'delete'} onPress={confirmDelete} /> : null}
            </View>

            {myBooks !== null || inBooks.length ? (
              <Card>
                <Label>Task lists</Label>
                {inBooks.length === 0 ? <Hint style={{ marginTop: 0, marginBottom: 8 }}>Not in any task list.</Hint> : null}
                <View style={styles.books}>
                  {inBooks.map((b) => (
                    <View key={b.id} style={[styles.bookChip, { backgroundColor: t.accentTint }]}>
                      <Pressable onPress={() => onOpenBook(b.id)} style={styles.bookName} accessibilityRole="link">
                        <BookIcon color={t.accent} size={12} />
                        <Text style={{ color: t.accent, fontWeight: '600' }}>{b.name}</Text>
                      </Pressable>
                      {b.can_edit ? (
                        <Pressable
                          accessibilityRole="button"
                          accessibilityLabel={`Take it out of ${b.name}`}
                          hitSlop={8}
                          disabled={busy !== ''}
                          onPress={() => inBook(`out${b.id}`, () => api.removeRecipe(b.id, b.recipe_id))}
                          style={styles.bookX}
                        >
                          <Text style={{ color: t.muted, fontSize: 17 }}>×</Text>
                        </Pressable>
                      ) : null}
                    </View>
                  ))}
                </View>
                {myBooks !== null ? (
                  picking ? (
                    <View>
                      {addable.map((b) => (
                        <Button
                          key={b.id}
                          small
                          kind="ghost"
                          title={b.name}
                          busy={busy === `in${b.id}`}
                          onPress={() => inBook(`in${b.id}`, () => addToBookAsking(api, b.id, [id]))}
                          style={{ marginBottom: 6 }}
                        />
                      ))}
                      <Button small kind="ghost" title="Cancel" onPress={() => setPicking(false)} />
                    </View>
                  ) : (
                    <Button
                      small
                      kind="ghost"
                      title={addable.length ? 'Add to a task list' : myBooks.length ? "It's in all your task lists" : 'You have no task lists'}
                      disabled={addable.length === 0}
                      onPress={() => setPicking(true)}
                    />
                  )
                ) : null}
              </Card>
            ) : null}

            <Text style={[styles.h2, { color: t.fg }]}>History</Text>
            {detail!.events.map((e, i) => (
              <View key={i} style={[styles.event, { borderColor: t.line }]}>
                <Text style={[styles.kind, { color: e.kind === 'completed' ? t.ok : e.kind === 'missed' || e.kind === 'skipped' ? t.due : t.fg }]}>
                  {e.kind}
                </Text>
                <View style={{ flex: 1 }}>
                  <Text style={{ color: t.fg }}>
                    {e.user_name}
                    {e.due_at ? <Text style={{ color: t.muted }}> {e.kind === 'postponed' ? 'until' : 'for'} {when(e.due_at, task.timezone)}</Text> : null}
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
  books: { flexDirection: 'row', flexWrap: 'wrap', gap: 6, marginBottom: 8 },
  bookChip: { flexDirection: 'row', alignItems: 'center', borderRadius: 999, paddingLeft: 10, paddingRight: 4, minHeight: 30 },
  bookName: { flexDirection: 'row', alignItems: 'center', paddingVertical: 4 },
  bookX: { paddingHorizontal: 6 },
});
