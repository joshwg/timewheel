// ActivityScreen is the family's activity log: tasks made, changed, done
// and deleted, the reminders sent, recipe books and devices; newest first,
// filtered by kind, with older entries on request.
import React, { useCallback, useEffect, useState } from 'react';
import { RefreshControl, ScrollView, StyleSheet, View } from 'react-native';

import { ActivityList } from '../ActivityList';
import type { Activity, ActivityType, Api } from '../api';
import { useTheme } from '../theme';
import { Button, Chip, ErrorText, Header, Hint } from '../ui';

const TYPES: { key: ActivityType; label: string }[] = [
  { key: '', label: 'Everything' },
  { key: 'task', label: 'Tasks' },
  { key: 'notified', label: 'Notifications' },
  { key: 'book', label: 'Recipe books' },
  { key: 'device', label: 'Devices' },
];

type Props = {
  api: Api;
  onBack: () => void;
  onOpenTask: (id: number) => void;
  onOpenBook: (id: number) => void;
  onError: (err: unknown) => void;
};

export function ActivityScreen({ api, onBack, onOpenTask, onOpenBook, onError }: Props) {
  const t = useTheme();
  const [type, setType] = useState<ActivityType>('');
  const [entries, setEntries] = useState<Activity[] | null>(null);
  const [more, setMore] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    try {
      const res = await api.activity({ type });
      setEntries(res.entries);
      setMore(res.more);
      setError('');
    } catch (err) {
      setError((err as Error).message);
      onError(err);
    }
  }, [api, type, onError]);

  useEffect(() => {
    setEntries(null);
    load();
  }, [load]);

  const older = async () => {
    if (!entries?.length) return;
    setBusy(true);
    try {
      const res = await api.activity({ type, before: entries[entries.length - 1].id });
      setEntries([...entries, ...res.entries]);
      setMore(res.more);
    } catch (err) {
      setError((err as Error).message);
      onError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <View style={{ flex: 1 }}>
      <Header title="Activity" onBack={onBack} />
      <ScrollView contentContainerStyle={styles.wrap} refreshControl={<RefreshControl refreshing={false} onRefresh={load} tintColor={t.accent} />}>
        <View style={styles.types}>
          {TYPES.map((x) => (
            <Chip key={x.key} label={x.label} on={type === x.key} onPress={() => setType(x.key)} />
          ))}
        </View>
        <ErrorText>{error}</ErrorText>
        {entries === null ? <Hint>Loading…</Hint> : entries.length === 0 ? <Hint>Nothing yet.</Hint> : null}
        {entries && entries.length > 0 ? <ActivityList entries={entries} onOpenTask={onOpenTask} onOpenBook={onOpenBook} /> : null}
        {more ? <Button kind="ghost" title="Older" busy={busy} onPress={older} style={{ marginTop: 10 }} /> : null}
        <Hint style={{ marginTop: 12 }}>Your family's log. Other people's private tasks and devices aren't shown.</Hint>
      </ScrollView>
    </View>
  );
}

const styles = StyleSheet.create({
  wrap: { padding: 14, paddingBottom: 40 },
  types: { flexDirection: 'row', flexWrap: 'wrap', marginBottom: 6 },
});
