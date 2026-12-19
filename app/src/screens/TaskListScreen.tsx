// TaskListScreen is the home screen: today's activities (what is due,
// with Done, Tomorrow and Skip buttons, then what was done today, struck
// through), what is coming up, and paused or finished tasks,
// with a search and (under "Filter and sort") the website's filters and
// sort orders.
import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Pressable, RefreshControl, SectionList, StyleSheet, Text, TextInput, View } from 'react-native';

import type { Activity, Api, Task } from '../api';
import { REFRESH_EVERY_MS, TODAY_SHOWN } from '../config';
import {
  canSearchAll,
  type Filter,
  narrowed as isNarrowed,
  NO_BOOK,
  NO_FILTER,
  type Option,
  REPEATS,
  SEARCH_ALL_MIN_CHARS,
  search,
  SORTS,
  STATUSES,
  TIMEFRAMES,
  WHOS,
} from '../filters';
import { relative, when } from '../format';
import { dismissTask } from '../notifications';
import { loadTimeframe, saveTimeframe } from '../storage';
import { useTheme } from '../theme';
import { BookIcon, Button, Chip, ErrorText, Header, Hint, statusColor } from '../ui';
import { ActivityList } from '../ActivityList';

type Props = {
  api: Api;
  // Bumped by the app to make the list reload (after an edit, or a Done
  // pressed on a notification).
  reloadKey: number;
  banner?: string;
  onOpen: (id: number) => void;
  onNew: () => void;
  onSettings: () => void;
  onBooks: () => void;
  onActivity: () => void;
  onOpenBook: (id: number) => void;
  onError: (err: unknown) => void;
  me: number; // the signed-in user's id, for the "Who" filter
  username: string; // whose timeframe to remember ('' while unknown)
  inFamily: boolean; // the "Who" filter matters
};

export function TaskListScreen({
  api,
  reloadKey,
  banner,
  onOpen,
  onNew,
  onSettings,
  onBooks,
  onActivity,
  onOpenBook,
  onError,
  me,
  username,
  inFamily,
}: Props) {
  const t = useTheme();
  const [list, setList] = useState<Task[] | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [busyId, setBusyId] = useState<number | null>(null);
  const [busyWhat, setBusyWhat] = useState('');
  const [typed, setTyped] = useState(''); // the search box, as typed
  // The search (once typing pauses), filters and sort order.
  const [filter, setFilter] = useState<Filter>(NO_FILTER);
  const [filtering, setFiltering] = useState(false); // the filter panel is open
  const change = (part: Partial<Filter>) => setFilter((f) => ({ ...f, ...part }));
  const { q, frame } = filter;

  // The timeframe sticks: the last one chosen comes back, per person.
  const frameLoaded = useRef(false);
  useEffect(() => {
    if (!username) return;
    let live = true;
    loadTimeframe(username).then((saved) => {
      if (!live) return;
      const known = TIMEFRAMES.find((f) => f.key === saved);
      if (known) setFilter((f) => ({ ...f, frame: known.key }));
      frameLoaded.current = true;
    });
    return () => {
      live = false;
    };
  }, [username]);
  useEffect(() => {
    if (username && frameLoaded.current) saveTimeframe(username, frame).catch(() => {});
  }, [username, frame]);
  const [today, setToday] = useState<{ entries: Activity[]; more: boolean } | null>(null);

  // Search a moment after typing stops; a new search starts with a few matches.
  useEffect(() => {
    const timer = setTimeout(() => change({ q: typed, all: false }), 300);
    return () => clearTimeout(timer);
  }, [typed]);

  const load = useCallback(async () => {
    try {
      // Today's activity is extra: the list still loads without it (an
      // older server, say).
      const [tasks, log] = await Promise.all([api.tasks(), api.activity({ today: true }).catch(() => null)]);
      setList(tasks);
      setToday(log);
      setError('');
    } catch (err) {
      setError((err as Error).message);
      onError(err);
    }
  }, [api, onError]);

  useEffect(() => {
    load();
    const timer = setInterval(load, REFRESH_EVERY_MS);
    return () => clearInterval(timer);
  }, [load, reloadKey]);

  const refresh = async () => {
    setRefreshing(true);
    await load();
    setRefreshing(false);
  };

  // act answers a task from the list: done, tomorrow (put off a day), skip
  // (not doing it this time) or undo (take back today's done or skip).
  const act = async (task: Pick<Task, 'id'>, what: 'done' | 'postpone' | 'skip' | 'undo') => {
    setBusyId(task.id);
    setBusyWhat(what);
    try {
      await (what === 'done'
        ? api.complete(task.id)
        : what === 'postpone'
          ? api.postpone(task.id)
          : what === 'skip'
            ? api.skip(task.id)
            : api.undo(task.id));
      if (what !== 'undo') dismissTask(task.id).catch(() => {});
      await load();
    } catch (err) {
      setError((err as Error).message);
      onError(err);
    } finally {
      setBusyId(null);
    }
  };

  const { shown, total } = search(list ?? [], filter, me);
  // The books tasks are in, to filter by.
  const books = new Map<number, string>();
  for (const x of list ?? []) for (const b of x.books ?? []) books.set(b.id, b.name);
  const bookOptions: { key: number; label: string }[] = [
    { key: 0, label: 'Any task list' },
    ...[...books].sort((a, b) => a[1].localeCompare(b[1])).map(([id, name]) => ({ key: id, label: name })),
    { key: NO_BOOK, label: 'In no task list' },
  ];
  const narrowedBy = isNarrowed(filter);
  const isDue = (x: Task) => x.status === 'due' || x.status === 'overdue';
  // Done today and not due again yet: shown struck through under today's
  // activities, and still listed under Upcoming (or Finished) at its next time.
  const isDoneToday = (x: Task) => !!x.done_today && !isDue(x);
  // Struck through whatever the timeframe; under Upcoming only when the
  // next time falls in it.
  const doneToday = search(list ?? [], { ...filter, frame: '' }, me).shown.filter(isDoneToday);
  const due = [...shown.filter(isDue), ...doneToday];
  const upcoming = shown.filter((x) => x.status === 'upcoming');
  const inactive = shown.filter((x) => x.status === 'paused' || x.status === 'finished');
  const searching = q.trim() !== '' || narrowedBy;
  const narrowed = searching || frame !== '';
  // Upcoming stays (with its timeframe chips) while the list is narrowed,
  // so a timeframe with nothing in it can be changed back.
  const sections = [
    { key: 'due', title: 'Today Activities', data: due, tone: t.due },
    { key: 'upcoming', title: 'Upcoming', data: upcoming, tone: t.fg },
    { key: 'inactive', title: 'Paused and finished', data: inactive, tone: t.muted },
  ].filter((s) => s.data.length > 0 || (s.key === 'upcoming' && narrowed && (filter.status === '' || filter.status === 'upcoming')));

  // chips is one filter's row of choices.
  const chips = <K extends string | number>(label: string, opts: { key: K; label: string }[], value: K, set: (k: K) => void) => (
    <View style={{ marginBottom: 4 }}>
      <Text style={{ color: t.muted, fontSize: 13, marginBottom: 4 }}>{label}</Text>
      <View style={styles.frames}>
        {opts.map((o) => (
          <Chip key={String(o.key)} label={o.label} on={value === o.key} onPress={() => set(o.key)} />
        ))}
      </View>
    </View>
  );

  return (
    <View style={{ flex: 1 }}>
      <Header
        title="Tasks"
        right={
          <View style={styles.headerLinks}>
            <Pressable accessibilityRole="button" accessibilityLabel="Task lists" onPress={onBooks} hitSlop={12}>
              <Text style={{ color: t.accent, fontSize: 16 }}>Task lists</Text>
            </Pressable>
            <Pressable accessibilityRole="button" accessibilityLabel="Settings" onPress={onSettings} hitSlop={12}>
              <Text style={{ color: t.accent, fontSize: 16 }}>Settings</Text>
            </Pressable>
          </View>
        }
      />
      <SectionList
        sections={sections}
        keyExtractor={(x) => String(x.id)}
        contentContainerStyle={styles.list}
        refreshControl={<RefreshControl refreshing={refreshing} onRefresh={refresh} tintColor={t.accent} />}
        ListHeaderComponent={
          <>
            {banner ? <Text style={[styles.banner, { backgroundColor: t.accentTint, color: t.accent }]}>{banner}</Text> : null}
            <ErrorText>{error}</ErrorText>
            {list && list.length > 0 ? (
              <TextInput
                value={typed}
                onChangeText={setTyped}
                placeholder="Task name contains…"
                placeholderTextColor={t.muted}
                autoCorrect={false}
                clearButtonMode="while-editing"
                returnKeyType="search"
                accessibilityLabel="Search tasks by name or notes"
                style={[styles.search, { color: t.fg, backgroundColor: t.card, borderColor: t.line }]}
              />
            ) : null}
            {list && list.length > 0 ? (
              <View style={styles.filterHead}>
                <Pressable accessibilityRole="button" onPress={() => setFiltering(!filtering)} hitSlop={8}>
                  <Text style={{ color: t.accent }}>
                    {filtering ? 'Hide filters ▴' : `Filter and sort${narrowedBy ? ' (on)' : ''} ▾`}
                  </Text>
                </Pressable>
                {narrowedBy ? (
                  <Pressable accessibilityRole="button" onPress={() => setFilter({ ...NO_FILTER, q: filter.q, frame })} hitSlop={8}>
                    <Text style={{ color: t.accent }}>Clear filters</Text>
                  </Pressable>
                ) : null}
              </View>
            ) : null}
            {filtering ? (
              <View style={[styles.panel, { borderColor: t.line, backgroundColor: t.card }]}>
                {chips('Status', STATUSES, filter.status, (status) => change({ status }))}
                {chips('Schedule', REPEATS, filter.repeat, (repeat) => change({ repeat }))}
                {inFamily ? chips('Whose', WHOS, filter.who, (who) => change({ who })) : null}
                {books.size > 0 || filter.book !== 0 ? chips('Task list', bookOptions, filter.book, (book) => change({ book })) : null}
                {chips('Sort by', SORTS as Option<string>[], filter.sort, (sort) => change({ sort: sort as Filter['sort'] }))}
              </View>
            ) : null}
            {searching ? (
              <View style={styles.count}>
                <Hint style={{ marginTop: 0, flexShrink: 1 }}>
                  {total === 0
                    ? `No task matches${q.trim() ? ` “${q.trim()}”` : ''}${narrowedBy ? ' with these filters' : ''}.`
                    : shown.length < total
                      ? `Showing ${shown.length} of ${total} matches.${canSearchAll(q) ? '' : ` Type at least ${SEARCH_ALL_MIN_CHARS} characters to see them all.`}`
                      : `${total} match${total === 1 ? '' : 'es'}.`}
                </Hint>
                {shown.length < total && canSearchAll(q) ? (
                  <Button small kind="ghost" title={`Show all ${total}`} onPress={() => change({ all: true })} />
                ) : null}
              </View>
            ) : null}
          </>
        }
        ListEmptyComponent={
          list === null ? (
            <Hint style={styles.empty}>Loading…</Hint>
          ) : (
            <View style={styles.empty}>
              <Hint style={{ textAlign: 'center' }}>Nothing scheduled yet.</Hint>
              <Button title="Create a task" onPress={onNew} style={{ marginTop: 12 }} />
            </View>
          )
        }
        renderSectionHeader={({ section }) => (
          <>
            <Text style={[styles.section, { color: section.tone }]}>{section.title}</Text>
            {section.key === 'upcoming' ? (
              <View style={styles.frames}>
                {TIMEFRAMES.map((f) => (
                  <Chip key={f.key} label={f.label} on={frame === f.key} onPress={() => change({ frame: f.key })} />
                ))}
              </View>
            ) : null}
            {section.key === 'upcoming' && section.data.length === 0 ? (
              <Hint style={{ marginTop: 0, marginBottom: 8 }}>
                {shown.length < total
                  ? 'More matches than shown; see above.'
                  : searching
                    ? 'No upcoming task matches.'
                    : 'Nothing coming up in this timeframe.'}
              </Hint>
            ) : null}
          </>
        )}
        ListFooterComponent={
          list && list.length > 0 && today ? (
            <View style={{ marginTop: 18 }}>
              <View style={styles.todayHead}>
                <Text style={[styles.section, { color: t.fg, marginTop: 0 }]}>Things I Did Today</Text>
                <Pressable accessibilityRole="button" onPress={onActivity} hitSlop={12}>
                  <Text style={{ color: t.accent }}>All activity</Text>
                </Pressable>
              </View>
              {today.entries.length > 0 ? (
                <ActivityList
                  entries={today.entries.slice(0, TODAY_SHOWN)}
                  onOpenTask={onOpen}
                  onOpenBook={onOpenBook}
                  onUndo={(id) => act({ id }, 'undo')}
                />
              ) : (
                <Hint style={{ marginTop: 0 }}>Nothing has happened yet today.</Hint>
              )}
              {today.more || today.entries.length > TODAY_SHOWN ? (
                <Pressable onPress={onActivity} hitSlop={8}>
                  <Text style={{ color: t.accent, marginTop: 8 }}>More today →</Text>
                </Pressable>
              ) : null}
            </View>
          ) : null
        }
        stickySectionHeadersEnabled={false}
        renderItem={({ item, section }) =>
          section.key === 'due' && isDoneToday(item) ? (
            <Pressable
              onPress={() => onOpen(item.id)}
              accessibilityLabel={`${item.title}, done today`}
              style={({ pressed }) => [
                styles.row,
                { backgroundColor: t.card, borderColor: t.line, borderLeftColor: t.muted, opacity: pressed ? 0.7 : 1 },
              ]}
            >
              <Text style={[styles.title, styles.doneTitle, { color: t.muted }]} numberOfLines={2}>
                {item.title}
              </Text>
              {item.can_undo ? (
                <Button
                  small
                  kind="ghost"
                  title="Undo"
                  busy={busyId === item.id && busyWhat === 'undo'}
                  disabled={busyId === item.id && busyWhat !== 'undo'}
                  onPress={() => act(item, 'undo')}
                />
              ) : null}
            </Pressable>
          ) : (
            <Pressable
              onPress={() => onOpen(item.id)}
              style={({ pressed }) => [
                styles.row,
                {
                  backgroundColor: item.status === 'due' || item.status === 'overdue' ? t.dueTint : t.card,
                  borderColor: t.line,
                  borderLeftColor: statusColor(t, item.status),
                  opacity: pressed ? 0.7 : item.status === 'paused' || item.status === 'finished' ? 0.75 : 1,
                },
              ]}
            >
              <View style={{ flex: 1 }}>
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
                <Text
                  style={{
                    color: statusColor(t, item.status),
                    fontSize: 13,
                    marginTop: 2,
                  }}
                >
                  {item.status === 'paused'
                    ? 'Paused'
                    : item.status === 'finished'
                      ? 'Finished'
                      : `${relative(item.due_at)} · ${when(item.due_at, item.timezone)}`}
                </Text>
              </View>
              {item.due_at && item.status !== 'paused' && item.status !== 'finished' ? (
                <View style={styles.actions}>
                  <Button
                    small
                    kind={item.status === 'upcoming' ? 'ghost' : 'primary'}
                    title="Done"
                    busy={busyId === item.id && busyWhat === 'done'}
                    disabled={busyId === item.id && busyWhat !== 'done'}
                    onPress={() => act(item, 'done')}
                  />
                  {item.status === 'upcoming' ? null : (
                    <>
                      {item.can_postpone ? (
                        <Button
                          small
                          kind="ghost"
                          title="Tomorrow"
                          busy={busyId === item.id && busyWhat === 'postpone'}
                          disabled={busyId === item.id && busyWhat !== 'postpone'}
                          onPress={() => act(item, 'postpone')}
                        />
                      ) : null}
                      <Button
                        small
                        kind="ghost"
                        title="Skip"
                        busy={busyId === item.id && busyWhat === 'skip'}
                        disabled={busyId === item.id && busyWhat !== 'skip'}
                        onPress={() => act(item, 'skip')}
                      />
                    </>
                  )}
                </View>
              ) : null}
            </Pressable>
          )
        }
      />
      <Pressable
        accessibilityRole="button"
        accessibilityLabel="New task"
        onPress={onNew}
        style={({ pressed }) => [styles.fab, { backgroundColor: t.accent, opacity: pressed ? 0.8 : 1 }]}
      >
        <Text style={[styles.fabText, { color: t.onAccent }]}>+</Text>
      </Pressable>
    </View>
  );
}

const styles = StyleSheet.create({
  list: { padding: 14, paddingBottom: 100 },
  headerLinks: { flexDirection: 'row', gap: 18 },
  todayHead: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', marginBottom: 6 },
  search: { borderWidth: 1, borderRadius: 8, paddingHorizontal: 12, paddingVertical: 9, fontSize: 16, marginBottom: 4 },
  filterHead: { flexDirection: 'row', justifyContent: 'space-between', marginTop: 6, marginBottom: 4 },
  panel: { borderWidth: 1, borderRadius: 10, padding: 10, marginBottom: 6 },
  frames: { flexDirection: 'row', flexWrap: 'wrap', marginBottom: 4 },
  count: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', gap: 8, marginBottom: 4 },
  banner: { padding: 10, borderRadius: 8, marginBottom: 10, overflow: 'hidden' },
  section: { fontSize: 15, fontWeight: '700', marginTop: 10, marginBottom: 8 },
  actions: { gap: 6 },
  inBooks: { flexDirection: 'row', alignItems: 'center', marginTop: 2 },
  row: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 10,
    padding: 12,
    borderRadius: 10,
    borderWidth: StyleSheet.hairlineWidth,
    borderLeftWidth: 5,
    marginBottom: 8,
  },
  title: { fontSize: 16, fontWeight: '600' },
  doneTitle: { flex: 1, fontWeight: '400', textDecorationLine: 'line-through' },
  empty: { alignItems: 'center', marginTop: 60 },
  fab: {
    position: 'absolute',
    right: 20,
    bottom: 28,
    width: 58,
    height: 58,
    borderRadius: 29,
    alignItems: 'center',
    justifyContent: 'center',
    elevation: 4,
    shadowColor: '#000',
    shadowOpacity: 0.2,
    shadowRadius: 6,
    shadowOffset: { width: 0, height: 3 },
  },
  fabText: { fontSize: 30, lineHeight: 34, fontWeight: '400' },
});
