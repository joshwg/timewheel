// Small shared building blocks for the screens.
import React, { forwardRef, useState } from 'react';
import {
  ActivityIndicator,
  Pressable,
  StyleSheet,
  Text,
  TextInput,
  type TextInputProps,
  View,
  type ViewStyle,
} from 'react-native';

import type { Horizon, Task } from './api';
import { type Theme, useTheme } from './theme';

type ButtonProps = {
  title: string;
  onPress: () => void;
  kind?: 'primary' | 'ghost' | 'danger' | 'dangerGhost'; // dangerGhost: outlined, in the error colour
  disabled?: boolean;
  busy?: boolean;
  small?: boolean;
  style?: ViewStyle;
};

export function Button({ title, onPress, kind = 'primary', disabled, busy, small, style }: ButtonProps) {
  const t = useTheme();
  const bg = kind === 'primary' ? t.accent : kind === 'danger' ? t.err : 'transparent';
  const fg = kind === 'ghost' ? t.accent : kind === 'danger' ? '#FFFFFF' : kind === 'dangerGhost' ? t.err : t.onAccent;
  const border = kind === 'danger' || kind === 'dangerGhost' ? t.err : t.accent;
  return (
    <Pressable
      accessibilityRole="button"
      onPress={onPress}
      disabled={disabled || busy}
      style={({ pressed }) => [
        styles.button,
        small && styles.small,
        { backgroundColor: bg, borderColor: border, opacity: disabled ? 0.5 : pressed ? 0.75 : 1 },
        style,
      ]}
    >
      {busy ? <ActivityIndicator color={fg} /> : <Text style={[styles.buttonText, { color: fg }]}>{title}</Text>}
    </Pressable>
  );
}

export function Field({ label, hint, ...props }: TextInputProps & { label: string; hint?: string }) {
  const t = useTheme();
  return (
    <View style={styles.field}>
      <Text style={[styles.label, { color: t.fg }]}>{label}</Text>
      <TextInput
        placeholderTextColor={t.muted}
        {...props}
        style={[styles.input, { color: t.fg, backgroundColor: t.bg, borderColor: t.line }, props.style]}
      />
      {hint ? <Text style={[styles.hint, { color: t.muted }]}>{hint}</Text> : null}
    </View>
  );
}

// PasswordField is a Field with an eye button that shows or hides what was
// typed. The eye is drawn with plain views, so it needs no icon font.
export const PasswordField = forwardRef<TextInput, Omit<TextInputProps, 'secureTextEntry'> & { label: string; hint?: string }>(
  function PasswordField({ label, hint, ...props }, ref) {
    const t = useTheme();
    const [shown, setShown] = useState(false);
    return (
      <View style={styles.field}>
        <Text style={[styles.label, { color: t.fg }]}>{label}</Text>
        <View>
          <TextInput
            ref={ref}
            placeholderTextColor={t.muted}
            autoCapitalize="none"
            autoCorrect={false}
            {...props}
            secureTextEntry={!shown}
            style={[styles.input, styles.inputWithEye, { color: t.fg, backgroundColor: t.bg, borderColor: t.line }, props.style]}
          />
          <Pressable
            accessibilityRole="button"
            accessibilityLabel={shown ? 'Hide password' : 'Show password'}
            accessibilityState={{ selected: shown }}
            onPress={() => setShown(!shown)}
            hitSlop={8}
            style={styles.eyeButton}
          >
            <Eye color={t.muted} slashed={shown} />
          </Pressable>
        </View>
        {hint ? <Text style={[styles.hint, { color: t.muted }]}>{hint}</Text> : null}
      </View>
    );
  },
);

// Eye matches the website's: open while the password is hidden (tap to
// show), struck through while it is shown (tap to hide).
function Eye({ color, slashed }: { color: string; slashed: boolean }) {
  return (
    <View style={styles.eye}>
      <View style={[styles.eyeLid, { borderColor: color }]} />
      <View style={[styles.eyePupil, { backgroundColor: color }]} />
      {slashed ? <View style={[styles.eyeSlash, { backgroundColor: color }]} /> : null}
    </View>
  );
}

export function Label({ children }: { children: React.ReactNode }) {
  const t = useTheme();
  return <Text style={[styles.label, { color: t.fg }]}>{children}</Text>;
}

export function Hint({ children, style }: { children: React.ReactNode; style?: object }) {
  const t = useTheme();
  return <Text style={[styles.hint, { color: t.muted }, style]}>{children}</Text>;
}

export function ErrorText({ children }: { children: React.ReactNode }) {
  const t = useTheme();
  if (!children) return null;
  return <Text style={[styles.error, { color: t.err, backgroundColor: t.errTint }]}>{children}</Text>;
}

export function Card({ children, style }: { children: React.ReactNode; style?: ViewStyle }) {
  const t = useTheme();
  return <View style={[styles.card, { backgroundColor: t.card, borderColor: t.line }, style]}>{children}</View>;
}

// Chip is a toggle pill (weekdays, repeat kinds).
export function Chip({ label, on, onPress }: { label: string; on: boolean; onPress: () => void }) {
  const t = useTheme();
  return (
    <Pressable
      accessibilityRole="checkbox"
      accessibilityState={{ checked: on }}
      onPress={onPress}
      style={[styles.chip, { borderColor: on ? t.accent : t.line, backgroundColor: on ? t.accentTint : 'transparent' }]}
    >
      <Text style={{ color: on ? t.accent : t.fg, fontWeight: on ? '600' : '400' }}>{label}</Text>
    </Pressable>
  );
}

// Header is a screen's title bar, with an optional back button and action.
export function Header({
  title,
  onBack,
  right,
}: {
  title: string;
  onBack?: () => void;
  right?: React.ReactNode;
}) {
  const t = useTheme();
  return (
    <View style={[styles.header, { borderColor: t.line, backgroundColor: t.card }]}>
      {onBack ? (
        <Pressable accessibilityRole="button" accessibilityLabel="Back" onPress={onBack} hitSlop={12} style={styles.back}>
          <View style={[styles.chevron, { borderColor: t.accent }]} />
          <Text style={{ color: t.accent, fontSize: 17, fontWeight: '600' }}>Back</Text>
        </Pressable>
      ) : null}
      <Text style={[styles.headerTitle, { color: t.fg }]} numberOfLines={1}>
        {title}
      </Text>
      <View style={styles.headerRight}>{right}</View>
    </View>
  );
}

// BookIcon is a small open book, for "in a recipe book" (drawn with
// views: the app has no icon font).
export function BookIcon({ color, size = 14 }: { color: string; size?: number }) {
  const page = { width: size / 2, height: size * 0.72, borderWidth: 1.5, borderColor: color };
  return (
    <View style={{ flexDirection: 'row', alignItems: 'flex-end', height: size, marginRight: 4 }} accessibilityElementsHidden importantForAccessibility="no">
      <View style={[page, { borderTopLeftRadius: size / 4, borderBottomLeftRadius: 1, borderRightWidth: 0.75 }]} />
      <View style={[page, { borderTopRightRadius: size / 4, borderBottomRightRadius: 1, borderLeftWidth: 0.75 }]} />
    </View>
  );
}

export const statusColor = (t: Theme, status: string) =>
  status === 'due' || status === 'overdue' ? t.due : status === 'paused' || status === 'finished' ? t.paused : t.accent;

const styles = StyleSheet.create({
  button: {
    minHeight: 44,
    paddingHorizontal: 18,
    borderRadius: 8,
    borderWidth: 1,
    alignItems: 'center',
    justifyContent: 'center',
  },
  small: { minHeight: 34, paddingHorizontal: 12 },
  buttonText: { fontSize: 16, fontWeight: '600' },
  field: { marginBottom: 14 },
  label: { fontSize: 15, fontWeight: '500', marginBottom: 5 },
  input: { borderWidth: 1, borderRadius: 8, paddingHorizontal: 12, paddingVertical: 10, fontSize: 16 },
  inputWithEye: { paddingRight: 48 },
  eyeButton: { position: 'absolute', right: 0, top: 0, bottom: 0, width: 46, alignItems: 'center', justifyContent: 'center' },
  eye: { width: 24, height: 24, alignItems: 'center', justifyContent: 'center' },
  eyeLid: { position: 'absolute', width: 22, height: 14, borderRadius: 11, borderWidth: 2 },
  eyePupil: { width: 6, height: 6, borderRadius: 3 },
  eyeSlash: { position: 'absolute', width: 2, height: 26, borderRadius: 1, transform: [{ rotate: '-45deg' }] },
  hint: { fontSize: 13, marginTop: 4 },
  error: { padding: 10, borderRadius: 8, marginBottom: 12, overflow: 'hidden' },
  card: { borderWidth: 1, borderRadius: 12, padding: 16, marginBottom: 14 },
  chip: { borderWidth: 1, borderRadius: 999, paddingHorizontal: 12, paddingVertical: 7, marginRight: 6, marginBottom: 6 },
  header: {
    flexDirection: 'row',
    alignItems: 'center',
    minHeight: 52,
    paddingHorizontal: 12,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
  back: { paddingRight: 10, flexDirection: 'row', alignItems: 'center', gap: 6 },
  // The back chevron, as on the website: two sides of a rotated square,
  // as tall as the text's capitals.
  chevron: { width: 9, height: 9, marginLeft: 4, borderLeftWidth: 2.2, borderBottomWidth: 2.2, borderRadius: 1, transform: [{ rotate: '45deg' }] },
  headerTitle: { flex: 1, fontSize: 18, fontWeight: '700' },
  headerRight: { flexDirection: 'row', alignItems: 'center' },
});

// How far off a task is, as the website shows it: a stripe colour, and a
// chip with the words.
const HORIZONS: Record<Horizon, { label: string; stripe: keyof Theme; bg?: keyof Theme; fg: keyof Theme }> = {
  today: { label: 'Today', stripe: 'due', bg: 'dueTint', fg: 'due' },
  tomorrow: { label: 'Tomorrow', stripe: 'tomorrow', bg: 'tomorrowTint', fg: 'tomorrow' },
  week: { label: 'This week', stripe: 'week', bg: 'weekTint', fg: 'week' },
  month: { label: 'This month', stripe: 'accent', bg: 'accentTint', fg: 'accent' },
  later: { label: 'Later', stripe: 'line', fg: 'muted' },
  far: { label: 'Far away', stripe: 'far', bg: 'far', fg: 'card' },
};

// stripeColor is the colour of a task row's left edge.
export function stripeColor(t: Theme, task: Pick<Task, 'status' | 'horizon'>): string {
  const h = task.horizon ? HORIZONS[task.horizon] : undefined;
  return h ? (t[h.stripe] as string) : statusColor(t, task.status);
}

export function HorizonChip({ horizon }: { horizon?: Horizon | '' }) {
  const t = useTheme();
  const h = horizon ? HORIZONS[horizon] : undefined;
  if (!h) return null;
  return (
    <View
      style={{
        alignSelf: 'flex-start',
        marginTop: 4,
        paddingHorizontal: 8,
        paddingVertical: 1,
        borderRadius: 999,
        borderWidth: 1,
        borderColor: h.bg ? 'transparent' : t.line,
        backgroundColor: h.bg ? (t[h.bg] as string) : 'transparent',
      }}
    >
      <Text style={{ color: t[h.fg] as string, fontSize: 12, fontWeight: '600' }}>{h.label}</Text>
    </View>
  );
}
