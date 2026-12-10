// BooksScreen lists recipe books: the user's own and their family's, and
// other people's public ones, searched by name. Each book opens like a
// tree branch to show the tasks inside it; tapping its name opens it.
import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Pressable, RefreshControl, SectionList, StyleSheet, Text, TextInput, View } from 'react-native';

import type { Api, Book } from '../api';
import { useTheme } from '../theme';
import { Button, ErrorText, Header, Hint } from '../ui';

type Props = {
  api: Api;
  reloadKey: number;
  onBack: () => void;
  onOpen: (id: number) => void;
  onNew: () => void;
  onError: (err: unknown) => void;
};

export function BooksScreen({ api, reloadKey, onBack, onOpen, onNew, onError }: Props) {
  const t = useTheme();
  const [q, setQ] = useState('');
  const [lists, setLists] = useState<{ mine: Book[]; public: Book[] } | null>(null);
  const [open, setOpen] = useState<Set<number>>(new Set());
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const seq = useRef(0);

  const load = useCallback(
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

  // Search as the user types, a moment after they stop.
  useEffect(() => {
    const timer = setTimeout(() => load(q), 300);
    return () => clearTimeout(timer);
  }, [q, load, reloadKey]);

  const refresh = async () => {
    setRefreshing(true);
    await load(q);
    setRefreshing(false);
  };

  const toggle = (id: number) =>
    setOpen((s) => {
      const next = new Set(s);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const searching = q.trim() !== '';
  const sections = lists
    ? [
        { title: 'Your task lists', data: lists.mine, empty: searching ? 'None of your task lists matches.' : 'No task lists yet.' },
        { title: 'Public task lists', data: lists.public, empty: searching ? 'No public task list matches.' : 'No public task lists yet.' },
      ]
    : [];

  return (
    <View style={{ flex: 1 }}>
      <Header title="Task lists" onBack={onBack} right={<Button small kind="ghost" title="New" onPress={onNew} />} />
      <SectionList
        sections={sections}
        keyExtractor={(b) => String(b.id)}
        contentContainerStyle={styles.list}
        keyboardShouldPersistTaps="handled"
        refreshControl={<RefreshControl refreshing={refreshing} onRefresh={refresh} tintColor={t.accent} />}
        ListHeaderComponent={
          <>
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
            <ErrorText>{error}</ErrorText>
            {lists === null ? <Hint>Loading…</Hint> : null}
          </>
        }
        renderSectionHeader={({ section }) => (
          <>
            <Text style={[styles.section, { color: t.fg }]}>{section.title}</Text>
            {section.data.length === 0 ? <Hint style={{ marginTop: 0, marginBottom: 8 }}>{section.empty}</Hint> : null}
          </>
        )}
        renderItem={({ item }) => {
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
                <Pressable style={{ flex: 1 }} onPress={() => onOpen(item.id)}>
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
        }}
        stickySectionHeadersEnabled={false}
      />
    </View>
  );
}

const styles = StyleSheet.create({
  list: { padding: 14, paddingBottom: 40 },
  search: { borderWidth: 1, borderRadius: 8, paddingHorizontal: 12, paddingVertical: 10, fontSize: 16, marginBottom: 6 },
  section: { fontSize: 15, fontWeight: '700', marginTop: 12, marginBottom: 8 },
  book: { borderWidth: StyleSheet.hairlineWidth, borderRadius: 10, padding: 12, marginBottom: 8 },
  bookRow: { flexDirection: 'row', alignItems: 'center', gap: 8 },
  twisty: { width: 22, alignItems: 'center' },
  name: { fontSize: 16, fontWeight: '600' },
  branch: { marginTop: 8, marginLeft: 10, paddingLeft: 12, borderLeftWidth: 2 },
});
