// BookScreen shows one recipe book and its tasks. Those who can change it
// turn its tasks on and off (the whole book or one at a time), tick their
// own tasks to add to it, take tasks out, and edit or delete it; anyone can
// share an export of it, and someone else's public book can be imported.
// With id null it is the form for a new book.
import React, { useCallback, useEffect, useState } from 'react';
import { Alert, Pressable, RefreshControl, ScrollView, Share, StyleSheet, Switch, Text, View, KeyboardAvoidingView } from 'react-native';

import type { Api, Book, BookInput, PauseFor, Recipe, Task } from '../api';
import { addToBookAsking } from '../bookAdd';
import { useTheme } from '../theme';
import { pausedText } from '../format';
import { PauseMenu } from '../PauseMenu';
import { Button, Card, ErrorText, Field, Header, Hint, Label } from '../ui';

type Props = {
  api: Api;
  id: number | null;
  onBack: () => void;
  // A new or imported book replaces this screen with the book's own.
  onOpenBook: (id: number) => void;
  onOpenTask: (id: number) => void;
  onChanged: () => void;
  onError: (err: unknown) => void;
};

const stateText: Record<string, string> = { on: 'On', paused: 'Paused', finished: 'Finished', none: 'No task' };

export function BookScreen({ api, id, onBack, onOpenBook, onOpenTask, onChanged, onError }: Props) {
  const t = useTheme();
  const [book, setBook] = useState<Book | null>(null);
  const [editing, setEditing] = useState<BookInput | null>(id === null ? { name: '', description: '', public: false } : null);
  const [adding, setAdding] = useState<Task[] | null>(null);
  const [ticked, setTicked] = useState<number[]>([]);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const [refreshing, setRefreshing] = useState(false);

  const load = useCallback(async () => {
    if (id === null) return;
    try {
      setBook(await api.book(id));
      setError('');
    } catch (err) {
      setError((err as Error).message);
      onError(err);
    }
  }, [api, id, onError]);

  useEffect(() => {
    load();
  }, [load]);

  // run does one change and shows the book it returns.
  // done is the message after it worked (or says it, once fn has run).
  const run = async (what: string, fn: () => Promise<Book | void>, done: string | (() => string) = '') => {
    setBusy(what);
    setError('');
    setMessage('');
    try {
      const b = await fn();
      if (b) setBook(b);
      setMessage(typeof done === 'function' ? done() : done);
      onChanged();
    } catch (err) {
      setError((err as Error).message);
      onError(err);
    } finally {
      setBusy('');
    }
  };

  const save = async () => {
    if (!editing) return;
    setBusy('save');
    setError('');
    try {
      if (id === null) {
        const b = await api.createBook(editing);
        onChanged();
        onOpenBook(b.id);
        return;
      }
      setBook(await api.updateBook(id, editing));
      setEditing(null);
      setMessage('Saved.');
      onChanged();
    } catch (err) {
      setError((err as Error).message);
      onError(err);
    } finally {
      setBusy('');
    }
  };

  const importIt = async () => {
    if (!book) return;
    setBusy('import');
    setError('');
    try {
      const b = await api.importBook(book.id);
      onChanged();
      onOpenBook(b.id);
    } catch (err) {
      setError((err as Error).message);
      onError(err);
    } finally {
      setBusy('');
    }
  };

  const exportIt = async () => {
    if (!book) return;
    try {
      const file = await api.exportBook(book.id);
      await Share.share({ title: `${book.name} (Timewheel task list)`, message: JSON.stringify(file, null, 2) });
    } catch (err) {
      setError((err as Error).message);
      onError(err);
    }
  };

  const remove = () => {
    if (!book) return;
    Alert.alert('Delete task list', `Delete the task list “${book.name}”? Tasks made from it stay.`, [
      { text: 'Cancel', style: 'cancel' },
      {
        text: 'Delete',
        style: 'destructive',
        onPress: async () => {
          try {
            await api.deleteBook(book.id);
            onChanged();
            onBack();
          } catch (err) {
            setError((err as Error).message);
            onError(err);
          }
        },
      },
    ]);
  };

  const showAdd = async () => {
    if (!book) return;
    try {
      // Tasks the book doesn't hold yet (one whose title it has for another
      // task goes in numbered, after asking: see addToBookAsking).
      const inBook = new Set(book.recipes.map((r) => r.task_id));
      setAdding((await api.tasks()).filter((x) => !inBook.has(x.id)));
      setTicked([]);
    } catch (err) {
      setError((err as Error).message);
      onError(err);
    }
  };

  // ---- the form (a new book, or editing this one) ----
  // Save is on only once something differs from the saved book, and the
  // name isn't blank.
  const changed =
    editing !== null &&
    (id === null || !book
      ? editing.name.trim() !== ''
      : editing.name !== book.name || editing.description !== book.description || editing.public !== book.public);
  if (editing) {
    return (
      <KeyboardAvoidingView style={{ flex: 1 }} behavior="padding">
        <Header title={id === null ? 'New task list' : 'Edit task list'} onBack={id === null ? onBack : () => setEditing(null)} />
        <ScrollView contentContainerStyle={styles.wrap} keyboardShouldPersistTaps="handled">
          <ErrorText>{error}</ErrorText>
          <Card>
            <Field label="Name" value={editing.name} onChangeText={(name) => setEditing({ ...editing, name })} maxLength={80} />
            <Field
              label="Description"
              value={editing.description}
              onChangeText={(description) => setEditing({ ...editing, description })}
              maxLength={1000}
              multiline
              style={{ minHeight: 70, textAlignVertical: 'top' }}
            />
            <View style={styles.toggle}>
              <View style={{ flex: 1 }}>
                <Text style={{ color: t.fg, fontSize: 16 }}>Public</Text>
                <Hint style={{ marginTop: 0 }}>Anyone can find and import it.</Hint>
              </View>
              <Switch
                value={editing.public}
                onValueChange={(v) => setEditing({ ...editing, public: v })}
                trackColor={{ true: t.accent, false: t.line }}
              />
            </View>
            <Button
              title={id === null ? 'Create' : 'Save'}
              onPress={save}
              busy={busy === 'save'}
              disabled={!changed || !editing.name.trim()}
            />
            {!editing.name.trim() ? <Hint style={{ color: t.due }}>Give the list a name.</Hint> : null}
            {id !== null && changed ? <Hint style={{ color: t.due }}>Unsaved changes</Hint> : null}
          </Card>
        </ScrollView>
      </KeyboardAvoidingView>
    );
  }

  const on = book?.recipes.filter((r) => r.state === 'on').length ?? 0;
  const off = book?.recipes.filter((r) => r.state === 'paused' || r.state === 'none').length ?? 0;
  const paused = book?.recipes.filter((r) => r.state === 'paused').length ?? 0;

  const recipeRow = (r: Recipe) => (
    <View key={r.id} style={[styles.recipe, { borderColor: t.line, borderLeftColor: r.state === 'on' ? t.accent : t.paused }]}>
      <Pressable style={{ flex: 1 }} disabled={!r.task_id} onPress={() => r.task_id && onOpenTask(r.task_id)}>
        {/* Accent: tapping opens its task. */}
        <Text style={[styles.title, { color: r.task_id ? t.accent : t.fg }]}>{r.title}</Text>
        <Text style={{ color: t.muted, fontSize: 13 }}>{r.schedule}</Text>
        {r.state ? (
          <Text style={{ color: r.state === 'on' ? t.accent : t.paused, fontSize: 13 }}>
            {r.state === 'paused' ? pausedText(r.paused_until) : stateText[r.state]}
          </Text>
        ) : null}
      </Pressable>
      {book?.can_edit ? (
        <View style={styles.actions}>
          {r.state === 'on' || r.state === 'paused' ? (
            <PauseMenu
              small
              title={r.state === 'paused' ? 'Change pause' : 'Pause'}
              busy={busy === `p${r.id}`}
              onPause={(p: PauseFor) => run(`p${r.id}`, () => api.setRecipeOn(book.id, r.id, false, p))}
            />
          ) : null}
          {r.state === 'on' ? null : r.state !== 'finished' ? (
            <Button small title="Turn on" busy={busy === `r${r.id}`} onPress={() => run(`r${r.id}`, () => api.setRecipeOn(book.id, r.id, true))} />
          ) : null}
          <Button
            small
            kind="ghost"
            title="Remove"
            onPress={() =>
              Alert.alert('Remove task', `Take “${r.title}” out of this list? Its task stays.`, [
                { text: 'Cancel', style: 'cancel' },
                { text: 'Remove', style: 'destructive', onPress: () => run(`x${r.id}`, () => api.removeRecipe(book.id, r.id)) },
              ])
            }
          />
        </View>
      ) : null}
    </View>
  );

  return (
    <View style={{ flex: 1 }}>
      <Header title={book?.name ?? 'Task list'} onBack={onBack} right={book?.can_edit ? (
        <Button small kind="ghost" title="Edit" onPress={() => setEditing({ name: book.name, description: book.description, public: book.public })} />
      ) : null} />
      <ScrollView
        contentContainerStyle={styles.wrap}
        refreshControl={<RefreshControl refreshing={refreshing} onRefresh={async () => { setRefreshing(true); await load(); setRefreshing(false); }} tintColor={t.accent} />}
      >
        <ErrorText>{error}</ErrorText>
        {message ? <Text style={[styles.msg, { color: t.ok, backgroundColor: t.accentTint }]}>{message}</Text> : null}
        {book ? (
          <>
            <Card>
              <Hint style={{ marginTop: 0 }}>
                {book.public ? 'Public · ' : ''}
                {book.family_name ? `${book.family_name} · ` : ''}made by {book.owner_name}
              </Hint>
              {book.description ? <Text style={{ color: t.fg, marginTop: 6 }}>{book.description}</Text> : null}
              <View style={styles.row}>
                {book.can_import ? <Button title="Import into my task lists" busy={busy === 'import'} onPress={importIt} /> : null}
                <Button kind="ghost" title="Share export" onPress={exportIt} />
              </View>
              {book.can_import ? (
                <Hint>Importing gives you your own copy with a task for each one in it, all paused until you turn them on.</Hint>
              ) : null}
            </Card>

            <View style={styles.headRow}>
              <Label>Tasks</Label>
              {book.can_edit && book.recipes.length > 0 ? (
                <View style={styles.actions}>
                  {off > 0 ? <Button small title="Turn on all" busy={busy === 'all'} onPress={() => run('all', () => api.setBookOn(book.id, true), 'Turned on.')} /> : null}
                  {on > 0 || paused > 0 ? (
                    <PauseMenu
                      small
                      title="Pause all"
                      busy={busy === 'none'}
                      onPause={(p: PauseFor) => run('none', () => api.setBookOn(book.id, false, p), 'Paused.')}
                    />
                  ) : null}
                </View>
              ) : null}
            </View>
            {book.recipes.length === 0 ? <Hint style={{ marginBottom: 10 }}>No tasks in this list yet.</Hint> : null}
            {book.recipes.map(recipeRow)}

            {book.can_edit ? (
              adding === null ? (
                <Button kind="ghost" title="Add my tasks" onPress={showAdd} style={{ marginTop: 6 }} />
              ) : (
                <Card style={{ marginTop: 6 }}>
                  <Label>Tick the tasks to add</Label>
                  {adding.length === 0 ? <Hint style={{ marginTop: 0 }}>All your tasks are in this list already.</Hint> : null}
                  {adding.map((task) => {
                    const on = ticked.includes(task.id);
                    return (
                      <Pressable
                        key={task.id}
                        accessibilityRole="checkbox"
                        accessibilityState={{ checked: on }}
                        onPress={() => setTicked(on ? ticked.filter((x) => x !== task.id) : [...ticked, task.id])}
                        style={({ pressed }) => [styles.pick, styles.pickRow, { borderColor: t.line, opacity: pressed ? 0.6 : 1 }]}
                      >
                        <View style={[styles.box, { borderColor: on ? t.accent : t.muted, backgroundColor: on ? t.accent : 'transparent' }]}>
                          {on ? <Text style={{ color: t.onAccent, fontSize: 13, fontWeight: '700' }}>✓</Text> : null}
                        </View>
                        <View style={{ flex: 1 }}>
                          <Text style={{ color: t.fg }}>{task.title}</Text>
                          <Text style={{ color: t.muted, fontSize: 13 }}>{task.schedule}</Text>
                        </View>
                      </Pressable>
                    );
                  })}
                  <View style={[styles.actions, { marginTop: 8 }]}>
                    {adding.length ? (
                      <Button
                        small
                        title={ticked.length > 1 ? `Add ${ticked.length} tasks` : 'Add'}
                        disabled={ticked.length === 0}
                        busy={busy === 'add'}
                        onPress={() => {
                          const ids = ticked;
                          setAdding(null);
                          let added = false;
                          run(
                            'add',
                            async () => {
                              const b = await addToBookAsking(api, book.id, ids);
                              added = b !== null;
                              return b ?? undefined;
                            },
                            () => (!added ? '' : ids.length > 1 ? `Added ${ids.length} tasks.` : 'Added.')
                          );
                        }}
                      />
                    ) : null}
                    <Button kind="ghost" small title="Cancel" onPress={() => setAdding(null)} />
                  </View>
                </Card>
              )
            ) : null}

            {book.can_delete ? <Button kind="danger" title="Delete list" onPress={remove} style={{ marginTop: 20 }} /> : null}
          </>
        ) : !error ? (
          <Hint>Loading…</Hint>
        ) : null}
      </ScrollView>
    </View>
  );
}

const styles = StyleSheet.create({
  wrap: { padding: 14, paddingBottom: 40 },
  msg: { padding: 10, borderRadius: 8, marginBottom: 10, overflow: 'hidden' },
  row: { flexDirection: 'row', flexWrap: 'wrap', gap: 8, marginTop: 12 },
  headRow: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', marginBottom: 6 },
  actions: { flexDirection: 'row', gap: 6, alignItems: 'center' },
  recipe: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
    padding: 12,
    borderRadius: 10,
    borderWidth: StyleSheet.hairlineWidth,
    borderLeftWidth: 5,
    marginBottom: 8,
  },
  title: { fontSize: 16, fontWeight: '600' },
  toggle: { flexDirection: 'row', alignItems: 'center', marginBottom: 14, gap: 10 },
  pick: { paddingVertical: 8, borderBottomWidth: StyleSheet.hairlineWidth },
  pickRow: { flexDirection: 'row', alignItems: 'center', gap: 10 },
  box: { width: 20, height: 20, borderRadius: 4, borderWidth: 2, alignItems: 'center', justifyContent: 'center' },
});
