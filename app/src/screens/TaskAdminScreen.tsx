// TaskAdminScreen is where tasks and task lists are looked after, as the
// website's Task Admin page: first the user's tasks, searched and filtered
// (by default those in no task list), each with Edit, Pause or Resume and
// Delete; then the task lists, the user's own and their family's and other
// people's public ones, searched by name. Each list opens like a tree
// branch to show the tasks inside it; tapping its name opens it.
import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Alert, Pressable, RefreshControl, SectionList, StyleSheet, Text, TextInput, View } from 'react-native';

import type { Api, Book, PauseFor, Task, TaskDetail } from '../api';
import {
  canSearchAll,
  type Filter,
  NO_BOOK,
  NO_FILTER,
  type Option,
  REPEATS,
  SEARCH_ALL_MIN_CHARS,
  search,
  SORTS,
  STATUSES,
  WHOS,
} from '../filters';
import { pausedText, relative, when } from '../format';
import { PauseMenu } from '../PauseMenu';
import { useTheme } from '../theme';
import { BookIcon, Button, Chip, ErrorText, Header, Hint, HorizonChip, statusColor, stripeColor } from '../ui';

type Props = {
  api: Api;
  reloadKey: number;
  me: number; // the signed-in user's id, for the "Whose" filter
  inFamily: boolean; // the "Whose" filter matters
  onBack: () => void;
  onOpenTask: (id: number) => void;
  onEditTask: (detail: TaskDetail) => void;
  onNewTask: () => void;
  onOpenBook: (id: number) => void;
  onNewBook: () => void;
  onChanged: () => void; // a task changed here (others may show it)
  onError: (err: unknown) => void;
};

// The task search starts with the tasks in no task list.
const START: Filter = { ...NO_FILTER, book: NO_BOOK };

type Section =
  | { key: 'tasks'; title: string; data: Task[] }
  | { key: 'mine' | 'public'; title: string; data: Book[]; empty: string };

export function TaskAdminScreen({
  api,
  reloadKey,
  me,
  inFamily,
  onBack,
  onOpenTask,
  onEditTask,
  onNewTask,
  onOpenBook,
  onNewBook,
  onChanged,
  onError,
}: Props) {
  const t = useTheme();
  const [tasks, setTasks] = useState<Task[] | null>(null);
  const [typed, setTyped] = useState(''); // the task search box, as typed
  const [filter, setFilter] = useState<Filter>(START);
  const [filtering, setFiltering] = useState(false); // the filter panel is open
  const change = (part: Partial<Filter>) => setFilter((f) => ({ ...f, ...part }));
  const [q, setQ] = useState(''); // the task list search
  const [lists, setLists] = useState<{ mine: Book[]; public: Book[] } | null>(null);
  const [open, setOpen] = useState<Set<number>>(new Set());
  const [refreshing, setRefreshing] = useState(false);
  const [busy, setBusy] = useState(''); // "e12", "p12", "d12": the action running on a task
  const [error, setError] = useState('');
  const seq = useRef(0);

  const loadTasks = useCallback(async () => {
    try {
      setTasks(await api.tasks());
    } catch (err) {
      setError((err as Error).message);
      onError(err);
    }
  }, [api, onError]);

  const loadLists = useCallback(
    async (query: string) => {
      const mine = ++seq.current;
      try {
        const res = await api.books(query.trim());
        if (mine !== seq.current) return;
        setLists(res);
        setError('');
      } catch (err) {
        if (mine !== seq.current) return;
        setError((err as Error).message);
        onError(err);
      }
    },
    [api, onError]
  );

  useEffect(() => {
    loadTasks();
  }, [loadTasks, reloadKey]);

  // Search as the user types, a moment after they stop.
  useEffect(() => {
    const timer = setTimeout(() => change({ q: typed, all: false }), 300);
    return () => clearTimeout(timer);
  }, [typed]);
  useEffect(() => {
    const timer = setTimeout(() => loadLists(q), 300);
    return () => clearTimeout(timer);
  }, [q, loadLists, reloadKey]);

  const refresh = async () => {
    setRefreshing(true);
    await Promise.all([loadTasks(), loadLists(q)]);
    setRefreshing(false);
  };

  // run does an action on a task, then reloads.
  const run = async (key: string, fn: () => Promise<unknown>) => {
    setBusy(key);
    setError('');
    try {
      await fn();
      await loadTasks();
      onChanged();
    } catch (err) {
      setError((err as Error).message);
      onError(err);
    } finally {
      setBusy('');
    }
  };
  const edit = async (task: Task) => {
    setBusy(`e${task.id}`);
    try {
      onEditTask(await api.task(task.id));
    } catch (err) {
      setError((err as Error).message);
      onError(err);
    } finally {
      setBusy('');
    }
  };
  const confirmDelete = (task: Task) =>
    Alert.alert('Delete task', `Delete “${task.title}” and its history? This can't be undone.`, [
      { text: 'Cancel', style: 'cancel' },
      { text: 'Delete', style: 'destructive', onPress: () => run(`d${task.id}`, () => api.deleteTask(task.id)) },
    ]);

  const toggle = (id: number) =>
    setOpen((s) => {
      const next = new Set(s);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const { shown, total } = search(tasks ?? [], filter, me);
  const tq = filter.q.trim();
  const others = filter.status !== '' || filter.repeat !== '' || filter.who !== '';
  const inList = filter.book === NO_BOOK ? ' in no task list' : filter.book > 0 ? ' in this task list' : '';
  const count =
    tasks === null
      ? 'Loading…'
      : tasks.length === 0
        ? 'No tasks yet.'
        : total === 0
          ? filter.book === NO_BOOK && !tq && !others
            ? 'Every task is in a task list. Choose “Any task list” to see them all.'
            : `No task matches${tq ? ` “${tq}”` : ''}${others ? ' with these filters' : ''}${filter.book === NO_BOOK ? ' among tasks in no task list' : filter.book > 0 ? ' in this task list' : ''}.`
          : shown.length < total
            ? `Showing ${shown.length} of ${total} matches.${canSearchAll(filter.q) ? '' : ` Type at least ${SEARCH_ALL_MIN_CHARS} characters to see them all.`}`
            : `${total} task${total === 1 ? '' : 's'}${inList}.`;
  const changedFromStart =
    filter.status !== '' || filter.repeat !== '' || filter.who !== '' || filter.sort !== '' || filter.book !== NO_BOOK;
  const bookOptions: { key: number; label: string }[] = [
    { key: NO_BOOK, label: 'In no task list' },
    { key: 0, label: 'Any task list' },
    ...(lists?.mine ?? []).map((b) => ({ key: b.id, label: b.name })),
  ];

  // chips is one filter's row of choices.
  const chips = <K extends string | number>(label: string, opts: { key: K; label: string }[], value: K, set: (k: K) => void) => (
    <View style={{ marginBottom: 4 }}>
      <Text style={{ color: t.muted, fontSize: 13, marginBottom: 4 }}>{label}</Text>
      <View style={styles.chips}>
        {opts.map((o) => (
          <Chip key={String(o.key)} label={o.label} on={value === o.key} onPress={() => set(o.key)} />
        ))}
      </View>
    </View>
  );

  const searchingLists = q.trim() !== '';
  const sections: Section[] = [
    { key: 'tasks', title: 'Tasks', data: shown },
    ...(lists
      ? ([
          { key: 'mine', title: 'Your task lists', data: lists.mine, empty: searchingLists ? 'None of your task lists matches.' : 'No task lists yet.' },
          { key: 'public', title: 'Public task lists', data: lists.public, empty: searchingLists ? 'No public task list matches.' : 'No public task lists yet.' },
        ] as Section[])
      : []),
  ];

  const taskRow = (item: Task) => (
    <Pressable
      onPress={() => onOpenTask(item.id)}
      style={({ pressed }) => [
        styles.row,
        {
          backgroundColor: item.status === 'due' || item.status === 'overdue' ? t.dueTint : t.card,
          borderColor: t.line,
          borderLeftColor: stripeColor(t, item),
          opacity: pressed ? 0.7 : item.status === 'paused' || item.status === 'finished' ? 0.8 : 1,
        },
      ]}
    >
      <Text style={[styles.title, { color: t.fg }]} numberOfLines={2}>
        {item.title}
      </Text>
      <Text style={{ color: t.muted, fontSize: 13 }} numberOfLines={1}>
        {item.schedule}
        {item.shared ? ` · ${item.assignee_name || 'Family'}` : ''}
      </Text>
      {item.books?.length ? (
        <View style={styles.inBooks} accessibilityLabel={`In task lists: ${item.books.map((b) => b.name).join(', ')}`}>
          <BookIcon color={t.accent} size={12} />
          <Text style={{ color: t.accent, fontSize: 13, flexShrink: 1 }} numberOfLines={1}>
            {item.books.map((b) => b.name).join(', ')}
          </Text>
        </View>
      ) : null}
      <HorizonChip horizon={item.horizon} />
      <Text style={{ color: statusColor(t, item.status), fontSize: 13, marginTop: 2 }}>
        {item.status === 'paused'
          ? pausedText(item.paused_until, item.timezone)
          : item.status === 'finished'
            ? 'Finished'
            : `${relative(item.due_at)} · ${when(item.due_at, item.timezone)}`}
      </Text>
      <View style={styles.actions}>
        <Button small kind="ghost" title="Edit" style={styles.action} busy={busy === `e${item.id}`} disabled={busy !== ''} onPress={() => edit(item)} />
        {item.status === 'paused' ? (
          <Button
            small
            kind="ghost"
            title="Resume"
            style={styles.action}
            busy={busy === `p${item.id}`}
            disabled={busy !== ''}
            onPress={() => run(`p${item.id}`, () => api.setPaused(item.id, false))}
          />
        ) : item.due_at ? (
          <PauseMenu
            small
            style={styles.action}
            busy={busy === `p${item.id}`}
            disabled={busy !== ''}
            onPause={(p: PauseFor) => run(`p${item.id}`, () => api.setPaused(item.id, true, p))}
          />
        ) : null}
        {item.can_delete ? (
          <Button small kind="dangerGhost" title="Delete" style={styles.action} busy={busy === `d${item.id}`} disabled={busy !== ''} onPress={() => confirmDelete(item)} />
        ) : null}
      </View>
    </Pressable>
  );

  const bookRow = (item: Book) => {
    const expanded = open.has(item.id);
    return (
      <View style={[styles.book, { backgroundColor: t.card, borderColor: t.line }]}>
        <View style={styles.bookRow}>
          <Pressable
            accessibilityRole="button"
            accessibilityLabel={expanded ? `Hide the tasks in ${item.name}` : `Show the tasks in ${item.name}`}
            accessibilityState={{ expanded }}
            onPress={() => toggle(item.id)}
            hitSlop={10}
            style={styles.twisty}
          >
            <Text style={{ color: t.accent, fontSize: 16 }}>{expanded ? '▾' : '▸'}</Text>
          </Pressable>
          <Pressable style={{ flex: 1 }} onPress={() => onOpenBook(item.id)}>
            <Text style={[styles.name, { color: t.fg }]}>
              {item.name}
              {item.public ? <Text style={{ color: t.accent, fontSize: 13 }}>  Public</Text> : null}
            </Text>
            <Text style={{ color: t.muted, fontSize: 13 }}>
              {item.recipe_count} task{item.recipe_count === 1 ? '' : 's'} · {item.family_name || item.owner_name}
            </Text>
          </Pressable>
        </View>
        {expanded ? (
          <View style={[styles.branch, { borderColor: t.accentTint }]}>
            {item.description ? <Hint style={{ marginTop: 0, marginBottom: 4 }}>{item.description}</Hint> : null}
            {item.recipes.length === 0 ? <Hint style={{ marginTop: 0 }}>No tasks yet.</Hint> : null}
            {item.recipes.map((r) => (
              <Text key={r.id} style={{ color: t.fg, paddingVertical: 2 }}>
                {r.title}
              </Text>
            ))}
          </View>
        ) : null}
      </View>
    );
  };

  return (
    <View style={{ flex: 1 }}>
      <Header title="Task Admin" onBack={onBack} right={<Button small kind="ghost" title="New task" onPress={onNewTask} />} />
      <SectionList<Task | Book, Section>
        sections={sections}
        keyExtractor={(x, i) => `${'status' in x ? 't' : 'b'}${x.id}-${i}`}
        contentContainerStyle={styles.list}
        keyboardShouldPersistTaps="handled"
        refreshControl={<RefreshControl refreshing={refreshing} onRefresh={refresh} tintColor={t.accent} />}
        ListHeaderComponent={<ErrorText>{error}</ErrorText>}
        renderSectionHeader={({ section }) =>
          section.key === 'tasks' ? (
            <>
              <Text style={[styles.section, { color: t.fg, marginTop: 0 }]}>Tasks</Text>
              {tasks && tasks.length > 0 ? (
                <>
                  <TextInput
                    value={typed}
                    onChangeText={setTyped}
                    placeholder="Name or notes contain…"
                    placeholderTextColor={t.muted}
                    autoCorrect={false}
                    clearButtonMode="while-editing"
                    returnKeyType="search"
                    accessibilityLabel="Search tasks by name or notes"
                    style={[styles.search, { color: t.fg, backgroundColor: t.card, borderColor: t.line }]}
                  />
                  <View style={styles.filterHead}>
                    <Pressable accessibilityRole="button" onPress={() => setFiltering(!filtering)} hitSlop={8}>
                      <Text style={{ color: t.accent }}>
                        {filtering ? 'Hide filters ▴' : `Filter and sort${changedFromStart ? ' (changed)' : ''} ▾`}
                      </Text>
                    </Pressable>
                    {changedFromStart ? (
                      <Pressable accessibilityRole="button" onPress={() => setFilter({ ...START, q: filter.q })} hitSlop={8}>
                        <Text style={{ color: t.accent }}>Reset filters</Text>
                      </Pressable>
                    ) : null}
                  </View>
                  {filtering ? (
                    <View style={[styles.panel, { borderColor: t.line, backgroundColor: t.card }]}>
                      {chips('Task list', bookOptions, filter.book, (book) => change({ book }))}
                      {chips('Status', STATUSES, filter.status, (status) => change({ status }))}
                      {chips('Schedule', REPEATS, filter.repeat, (repeat) => change({ repeat }))}
                      {inFamily ? chips('Whose', WHOS, filter.who, (who) => change({ who })) : null}
                      {chips('Sort by', SORTS as Option<string>[], filter.sort, (sort) => change({ sort: sort as Filter['sort'] }))}
                    </View>
                  ) : null}
                </>
              ) : null}
              <View style={styles.count}>
                <Hint style={{ marginTop: 0, flexShrink: 1 }}>{count}</Hint>
                {shown.length < total && canSearchAll(filter.q) ? (
                  <Button small kind="ghost" title={`Show all ${total}`} onPress={() => change({ all: true })} />
                ) : null}
              </View>
            </>
          ) : (
            <>
              {section.key === 'mine' ? (
                <>
                  <View style={styles.listsHead}>
                    <Text style={[styles.section, { color: t.fg, marginTop: 0, marginBottom: 0 }]}>Task lists</Text>
                    <Button small kind="ghost" title="New list" onPress={onNewBook} />
                  </View>
                  <TextInput
                    value={q}
                    onChangeText={setQ}
                    placeholder="List name contains…"
                    placeholderTextColor={t.muted}
                    autoCorrect={false}
                    returnKeyType="search"
                    accessibilityLabel="Search task lists by name"
                    style={[styles.search, { color: t.fg, backgroundColor: t.card, borderColor: t.line }]}
                  />
                </>
              ) : null}
              <Text style={[styles.sub, { color: t.fg }]}>{section.title}</Text>
              {section.data.length === 0 ? <Hint style={{ marginTop: 0, marginBottom: 8 }}>{section.empty}</Hint> : null}
            </>
          )
        }
        renderItem={({ item, section }) => (section.key === 'tasks' ? taskRow(item as Task) : bookRow(item as Book))}
        stickySectionHeadersEnabled={false}
      />
    </View>
  );
}

const styles = StyleSheet.create({
  list: { padding: 14, paddingBottom: 40 },
  search: { borderWidth: 1, borderRadius: 8, paddingHorizontal: 12, paddingVertical: 10, fontSize: 16, marginBottom: 6 },
  filterHead: { flexDirection: 'row', justifyContent: 'space-between', marginTop: 2, marginBottom: 4 },
  panel: { borderWidth: 1, borderRadius: 10, padding: 10, marginBottom: 6 },
  chips: { flexDirection: 'row', flexWrap: 'wrap', marginBottom: 4 },
  count: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', gap: 8, marginBottom: 6 },
  section: { fontSize: 17, fontWeight: '700', marginTop: 12, marginBottom: 8 },
  sub: { fontSize: 15, fontWeight: '700', marginTop: 10, marginBottom: 8 },
  listsHead: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', marginTop: 22, marginBottom: 8 },
  row: { padding: 12, borderRadius: 10, borderWidth: StyleSheet.hairlineWidth, borderLeftWidth: 5, marginBottom: 8 },
  title: { fontSize: 16, fontWeight: '600' },
  inBooks: { flexDirection: 'row', alignItems: 'center', marginTop: 2 },
  actions: { flexDirection: 'row', flexWrap: 'wrap', alignItems: 'center', gap: 6, marginTop: 8 },
  action: { minWidth: 84, height: 34 }, // Edit, Pause and Delete the same size
  book: { borderWidth: StyleSheet.hairlineWidth, borderRadius: 10, padding: 12, marginBottom: 8 },
  bookRow: { flexDirection: 'row', alignItems: 'center', gap: 8 },
  twisty: { width: 22, alignItems: 'center' },
  name: { fontSize: 16, fontWeight: '600' },
  branch: { marginTop: 8, marginLeft: 10, paddingLeft: 12, borderLeftWidth: 2 },
});
