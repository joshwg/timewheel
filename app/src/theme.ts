// Colours, matching the website: teal for Timewheel, amber for what is due.
import { useColorScheme } from 'react-native';

export type Theme = {
  bg: string;
  card: string;
  fg: string;
  muted: string;
  line: string;
  accent: string;
  accentTint: string;
  onAccent: string;
  due: string;
  dueTint: string;
  paused: string;
  tomorrow: string;
  tomorrowTint: string;
  week: string;
  weekTint: string;
  far: string;
  farTint: string;
  ok: string;
  err: string;
  errTint: string;
  dark: boolean;
};

const light: Theme = {
  bg: '#F4F6F6', card: '#FFFFFF', fg: '#1D2433', muted: '#5F6B7A', line: '#DDE3E6',
  accent: '#0F766E', accentTint: '#E3F2F0', onAccent: '#FFFFFF',
  due: '#B45309', dueTint: '#FFF3E0', paused: '#6B7280',
  tomorrow: '#BE185D', tomorrowTint: '#FDE8F1', week: '#1D5FBF', weekTint: '#E6EFFC', far: '#6D3FC0', farTint: '#ECE6FC',
  ok: '#1E6B35', err: '#A52A1A', errTint: '#FDECEA',
  dark: false,
};

const dark: Theme = {
  bg: '#111618', card: '#1A2124', fg: '#E5ECEE', muted: '#9AA7B2', line: '#2E393E',
  accent: '#4FD1C0', accentTint: '#173431', onAccent: '#111618',
  due: '#F5B14C', dueTint: '#3A2A12', paused: '#9AA3AD',
  tomorrow: '#F48FB8', tomorrowTint: '#3F1C2C', week: '#8AB8F8', weekTint: '#1A2C47', far: '#BDA4F5', farTint: '#2C2348',
  ok: '#8FD6A6', err: '#F2A093', errTint: '#3A1C18',
  dark: true,
};

export function useTheme(): Theme {
  return useColorScheme() === 'dark' ? dark : light;
}
