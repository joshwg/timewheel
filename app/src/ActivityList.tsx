// ActivityList shows activity log entries: when, who, what (tappable when
// the task or book still exists) and any detail, with an Undo button on a
// done or skipped that can still be taken back.
import React, { useState } from 'react';
import { Pressable, StyleSheet, Text, View } from 'react-native';

import type { Activity } from './api';
import { clockTime } from './format';
import { useTheme } from './theme';
import { Button } from './ui';

type Props = {
  entries: Activity[];
  onOpenTask: (id: number) => void;
  onOpenBook: (id: number) => void;
  // onUndo takes back the done or skipped on a task; without it there are
  // no Undo buttons.
  onUndo?: (taskId: number) => Promise<void>;
};

function stamp(at: string): string {
  const d = new Date(at);
  const today = new Date();
  const time = clockTime(d);
  return d.toDateString() === today.toDateString() ? time : `${d.toLocaleDateString([], { month: 'short', day: 'numeric' })}, ${time}`;
}

export function ActivityList({ entries, onOpenTask, onOpenBook, onUndo }: Props) {
  const t = useTheme();
  const [undoing, setUndoing] = useState<number | null>(null); // the entry whose Undo is running
  const undo = async (e: Activity) => {
    if (!onUndo || !e.task_id) return;
    setUndoing(e.id);
    try {
      await onUndo(e.task_id);
    } finally {
      setUndoing(null);
    }
  };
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
            <View style={styles.text}>
              <Text style={{ color: t.muted, fontSize: 12 }}>{stamp(e.at)}</Text>
              <Text style={{ color: t.fg }}>
                <Text style={{ fontWeight: '600' }}>{e.who}</Text> <Text style={open ? { color: t.accent } : undefined}>{e.what}</Text>
              </Text>
              {e.detail ? <Text style={{ color: t.muted, fontSize: 13 }}>{e.detail}</Text> : null}
            </View>
            {onUndo && e.can_undo && e.task_id ? (
              <Button small kind="ghost" title="Undo" busy={undoing === e.id} disabled={undoing !== null} onPress={() => undo(e)} />
            ) : null}
          </Pressable>
        );
      })}
    </View>
  );
}

const styles = StyleSheet.create({
  list: { borderWidth: StyleSheet.hairlineWidth, borderRadius: 10, overflow: 'hidden' },
  row: { flexDirection: 'row', alignItems: 'center', gap: 10, paddingVertical: 9, paddingHorizontal: 12 },
  text: { flex: 1, gap: 2 },
});
