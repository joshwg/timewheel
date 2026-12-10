// TaskListScreen is the home screen: what is due now (with a Done button),
// what is coming up, and paused or finished tasks.
import React, { useCallback, useEffect, useState } from 'react';
import { Pressable, RefreshControl, SectionList, StyleSheet, Text, TextInput, View } from 'react-native';

import type { Api, Task } from '../api';
import { REFRESH_EVERY_MS } from '../config';
import { matches, TIMEFRAMES, type Timeframe, within } from '../filters';
import { relative, when } from '../format';
import { dismissTask } from '../notifications';
import { useTheme } from '../theme';
import { Button, Chip, ErrorText, Header, Hint, statusColor } from '../ui';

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
  onError: (err: unknown) => void;
};

export function TaskListScreen({ api, reloadKey, banner, onOpen, onNew, onSettings, onBooks, onError }: Props) {
  const t = useTheme();
  const [list, setList] = useState<Task[] | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [busyId, setBusyId] = useState<number | null>(null);
  const [q, setQ] = useState('');
  const [frame, setFrame] = useState<Timeframe>('');

  const load = useCallback(async () => {
    try {
      setList(await api.tasks());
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

  const done = async (task: Task) => {
    setBusyId(task.id);
    try {
      await api.complete(task.id);
      dismissTask(task.id).catch(() => {});
      await load();
    } catch (err) {
      setError((err as Error).message);
      onError(err);
    } finally {
      setBusyId(null);
    }
  };

  const found = list?.filter((x) => matches(x, q)) ?? [];
  const due = found.filter((x) => x.status === 'due' || x.status === 'overdue');
  const upcoming = found.filter((x) => x.status === 'upcoming' && within(x, frame));
  const inactive = found.filter((x) => x.status === 'paused' || x.status === 'finished');
  const narrowed = q.trim() !== '' || frame !== '';
  // Upcoming stays (with its timeframe chips) while the list is narrowed,
  // so a timeframe with nothing in it can be changed back.
  const sections = [
    { key: 'due', title: 'Due now', data: due, tone: t.due },
    { key: 'upcoming', title: 'Upcoming', data: upcoming, tone: t.fg },
    { key: 'inactive', title: 'Paused and finished', data: inactive, tone: t.muted },
  ].filter((s) => s.data.length > 0 || (s.key === 'upcoming' && narrowed));

  return (
    <View style={{ flex: 1 }}>
      <Header
        title="Tasks"
        right={
          <View style={styles.headerLinks}>
            <Pressable accessibilityRole="button" accessibilityLabel="Recipe books" onPress={onBooks} hitSlop={12}>
              <Text style={{ color: t.accent, fontSize: 16 }}>Books</Text>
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
                value={q}
                onChangeText={setQ}
                placeholder="Task name contains…"
                placeholderTextColor={t.muted}
                autoCorrect={false}
                clearButtonMode="while-editing"
                returnKeyType="search"
                accessibilityLabel="Search tasks by name"
                style={[styles.search, { color: t.fg, backgroundColor: t.card, borderColor: t.line }]}
              />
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
                  <Chip key={f.key} label={f.label} on={frame === f.key} onPress={() => setFrame(f.key)} />
                ))}
              </View>
            ) : null}
            {section.key === 'upcoming' && section.data.length === 0 ? (
              <Hint style={{ marginTop: 0, marginBottom: 8 }}>
                {q.trim() ? 'No upcoming task matches.' : 'Nothing coming up in this timeframe.'}
              </Hint>
            ) : null}
          </>
        )}
        stickySectionHeadersEnabled={false}
        renderItem={({ item }) => (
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
              <Text style={{ color: statusColor(t, item.status), fontSize: 13, marginTop: 2 }}>
                {item.status === 'paused'
                  ? 'Paused'
                  : item.status === 'finished'
                    ? 'Finished'
                    : `${relative(item.due_at)} · ${when(item.due_at, item.timezone)}`}
              </Text>
            </View>
            {item.due_at && item.status !== 'paused' && item.status !== 'finished' ? (
              <Button
                small
                kind={item.status === 'upcoming' ? 'ghost' : 'primary'}
                title="Done"
                busy={busyId === item.id}
                onPress={() => done(item)}
              />
            ) : null}
          </Pressable>
        )}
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
  search: { borderWidth: 1, borderRadius: 8, paddingHorizontal: 12, paddingVertical: 9, fontSize: 16, marginBottom: 4 },
  frames: { flexDirection: 'row', flexWrap: 'wrap', marginBottom: 4 },
  banner: { padding: 10, borderRadius: 8, marginBottom: 10, overflow: 'hidden' },
  section: { fontSize: 15, fontWeight: '700', marginTop: 10, marginBottom: 8 },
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
