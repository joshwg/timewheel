// ActivityList shows activity log entries: when, who, what (tappable when
// the task or book still exists) and any detail.
import React from 'react';
import { Pressable, StyleSheet, Text, View } from 'react-native';

import type { Activity } from './api';
import { useTheme } from './theme';

type Props = {
  entries: Activity[];
  onOpenTask: (id: number) => void;
  onOpenBook: (id: number) => void;
};

function stamp(at: string): string {
  const d = new Date(at);
  const today = new Date();
  const time = d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
  return d.toDateString() === today.toDateString() ? time : `${d.toLocaleDateString([], { month: 'short', day: 'numeric' })}, ${time}`;
}

export function ActivityList({ entries, onOpenTask, onOpenBook }: Props) {
  const t = useTheme();
  return (
    <View style={[styles.list, { backgroundColor: t.card, borderColor: t.line }]}>
      {entries.map((e, i) => {
        const open = e.task_id ? () => onOpenTask(e.task_id!) : e.book_id ? () => onOpenBook(e.book_id!) : undefined;
        return (
          <Pressable
            key={e.id}
            disabled={!open}
            onPress={open}
            style={({ pressed }) => [styles.row, i > 0 && { borderTopWidth: StyleSheet.hairlineWidth, borderColor: t.line }, { opacity: pressed ? 0.6 : 1 }]}
          >
            <Text style={{ color: t.muted, fontSize: 12 }}>{stamp(e.at)}</Text>
            <Text style={{ color: t.fg }}>
              <Text style={{ fontWeight: '600' }}>{e.who}</Text> <Text style={open ? { color: t.accent } : undefined}>{e.what}</Text>
            </Text>
            {e.detail ? <Text style={{ color: t.muted, fontSize: 13 }}>{e.detail}</Text> : null}
          </Pressable>
        );
      })}
    </View>
  );
}

const styles = StyleSheet.create({
  list: { borderWidth: StyleSheet.hairlineWidth, borderRadius: 10, overflow: 'hidden' },
  row: { paddingVertical: 9, paddingHorizontal: 12, gap: 2 },
});
