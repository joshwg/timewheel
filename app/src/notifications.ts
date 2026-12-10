// Push notifications: permission, the Android channel, the "Done" button
// on task notifications, and registering this phone's Expo push token with
// the server, which sends through Expo's push service.
import Constants from 'expo-constants';
import * as Device from 'expo-device';
import * as Notifications from 'expo-notifications';
import { Platform } from 'react-native';

import type { Api } from './api';
import { ACTION_DONE, NOTIFICATION_CATEGORY, NOTIFICATION_CHANNEL } from './config';

// Show notifications that arrive while the app is open, too.
Notifications.setNotificationHandler({
  handleNotification: async () => ({
    shouldShowBanner: true,
    shouldShowList: true,
    shouldPlaySound: true,
    shouldSetBadge: false,
  }),
});

let prepared = false;

// prepare sets up the channel and the Done category (once per launch).
async function prepare(): Promise<void> {
  if (prepared) return;
  prepared = true;
  if (Platform.OS === 'android') {
    await Notifications.setNotificationChannelAsync(NOTIFICATION_CHANNEL, {
      name: 'Task reminders',
      importance: Notifications.AndroidImportance.HIGH,
      sound: 'default',
    });
  }
  await Notifications.setNotificationCategoryAsync(NOTIFICATION_CATEGORY, [
    {
      identifier: ACTION_DONE,
      buttonTitle: 'Done',
      // The app comes forward to send it; iOS asks for the phone to be
      // unlocked first.
      options: { opensAppToForeground: true },
    },
  ]);
}

export type PushStatus = 'on' | 'denied' | 'unavailable' | 'error';

// registerForPush asks permission (the first time), and sends this phone's
// push token to the server. Returns what happened, for the settings screen.
export async function registerForPush(api: Api): Promise<{ status: PushStatus; detail?: string }> {
  try {
    await prepare();
    if (!Device.isDevice) {
      return { status: 'unavailable', detail: 'Push notifications need a real phone, not a simulator.' };
    }
    let { status } = await Notifications.getPermissionsAsync();
    if (status !== 'granted') {
      status = (await Notifications.requestPermissionsAsync()).status;
    }
    if (status !== 'granted') {
      return { status: 'denied', detail: 'Notifications are off for Timewheel in the phone settings.' };
    }
    const projectId = Constants.expoConfig?.extra?.eas?.projectId ?? Constants.easConfig?.projectId;
    if (!projectId) {
      return { status: 'unavailable', detail: 'This build has no EAS project id (run eas init).' };
    }
    const { data } = await Notifications.getExpoPushTokenAsync({ projectId });
    await api.setPushToken(data);
    return { status: 'on' };
  } catch (err) {
    return { status: 'error', detail: (err as Error).message };
  }
}

// What a tapped notification asks for.
export type NotificationIntent = { taskId: number; done: boolean };

// intentOf reads a notification response: which task, and whether the
// Done button was pressed (rather than the notification itself).
export function intentOf(response: Notifications.NotificationResponse | null): NotificationIntent | null {
  if (!response) return null;
  const data = response.notification.request.content.data as { taskId?: unknown } | undefined;
  const taskId = typeof data?.taskId === 'number' ? data.taskId : Number(data?.taskId);
  if (!Number.isFinite(taskId) || taskId <= 0) return null;
  return { taskId, done: response.actionIdentifier === ACTION_DONE };
}

// Dismisses a task's notifications once it has been dealt with.
export async function dismissTask(taskId: number): Promise<void> {
  const shown = await Notifications.getPresentedNotificationsAsync();
  await Promise.all(
    shown
      .filter((n) => intentOf({ notification: n, actionIdentifier: '' } as Notifications.NotificationResponse)?.taskId === taskId)
      .map((n) => Notifications.dismissNotificationAsync(n.request.identifier))
  );
}
