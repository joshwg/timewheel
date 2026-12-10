// PinScreen sets the app's PIN after logging in (mode "setup", entered
// twice) and unlocks the app with it (mode "unlock"), offering biometrics
// when they are turned on. Too many wrong PINs sign the phone out.
import * as LocalAuthentication from 'expo-local-authentication';
import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Pressable, StyleSheet, Switch, Text, View } from 'react-native';

import { PIN_LENGTH, PIN_MAX_ATTEMPTS } from '../config';
import { biometricEnabled, checkPin, setBiometricEnabled, setPin } from '../storage';
import { useTheme } from '../theme';
import { Button, Hint } from '../ui';

type Props =
  | { mode: 'setup'; onDone: () => void; onCancel?: () => void }
  | { mode: 'change'; onDone: () => void; onCancel: () => void; onSignOut: () => void }
  | { mode: 'unlock'; onDone: () => void; onSignOut: () => void };

// canUseBiometrics reports whether the phone has biometrics set up.
export async function canUseBiometrics(): Promise<boolean> {
  return (await LocalAuthentication.hasHardwareAsync()) && (await LocalAuthentication.isEnrolledAsync());
}

export async function promptBiometrics(): Promise<boolean> {
  const res = await LocalAuthentication.authenticateAsync({
    promptMessage: 'Unlock Timewheel',
    cancelLabel: 'Use PIN',
    disableDeviceFallback: true,
  });
  return res.success;
}

export function PinScreen(props: Props) {
  const t = useTheme();
  const [pin, setPinText] = useState('');
  const [verified, setVerified] = useState(props.mode !== 'change');
  const [first, setFirst] = useState<string | null>(null); // setup/change: the first entry
  const [message, setMessage] = useState('');
  const [bioAvailable, setBioAvailable] = useState(false);
  const [bioOn, setBioOn] = useState(false);
  const checking = useRef(false);

  const tryBiometrics = useCallback(async () => {
    if (props.mode === 'unlock' && (await promptBiometrics())) props.onDone();
  }, [props]);

  useEffect(() => {
    (async () => {
      const avail = await canUseBiometrics();
      setBioAvailable(avail);
      if (props.mode === 'setup') {
        setBioOn(avail);
      } else if (props.mode === 'change') {
        setBioOn(avail && (await biometricEnabled()));
      } else if (avail && (await biometricEnabled())) {
        setBioOn(true);
        tryBiometrics();
      }
    })();
    // Only on first show.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const entered = async (value: string) => {
    if (checking.current) return;
    checking.current = true;
    try {
      if (props.mode === 'unlock' || (props.mode === 'change' && !verified)) {
        const left = await checkPin(value, PIN_MAX_ATTEMPTS);
        setPinText('');
        if (left === null) {
          if (props.mode === 'change') {
            setVerified(true);
            setMessage('');
          } else {
            props.onDone();
          }
        } else if (left === 0) {
          props.onSignOut();
        } else {
          setMessage(`Wrong PIN. ${left} ${left === 1 ? 'try' : 'tries'} left before you'll need your password.`);
        }
        return;
      }
      if (first === null) {
        setFirst(value);
        setPinText('');
        setMessage('Enter it again to confirm.');
        return;
      }
      if (value !== first) {
        setFirst(null);
        setPinText('');
        setMessage("The PINs didn't match. Start again.");
        return;
      }
      await setPin(value);
      if (props.mode === 'setup') {
        await setBiometricEnabled(bioAvailable && bioOn);
      }
      props.onDone();
    } finally {
      checking.current = false;
    }
  };

  const press = (key: string) => {
    if (checking.current) return;
    if (key === '⌫') {
      setPinText((p) => p.slice(0, -1));
      return;
    }
    const next = (pin + key).slice(0, PIN_LENGTH);
    setPinText(next);
    if (next.length === PIN_LENGTH) entered(next);
  };

  const title =
    props.mode === 'unlock'
      ? 'Enter your PIN'
      : props.mode === 'change' && !verified
        ? 'Enter your current PIN'
        : first === null
          ? `Choose a ${PIN_LENGTH}-digit PIN`
          : 'Confirm your PIN';

  return (
    <View style={styles.wrap}>
      <Text style={[styles.title, { color: t.fg }]}>{title}</Text>
      <Hint style={styles.center}>
        {message ||
          (props.mode === 'setup'
            ? 'You will use it to open Timewheel on this phone.'
            : 'Timewheel locks when it has been in the background.')}
      </Hint>
      <View style={styles.dots}>
        {Array.from({ length: PIN_LENGTH }, (_, i) => (
          <View
            key={i}
            style={[styles.dot, { borderColor: t.accent, backgroundColor: i < pin.length ? t.accent : 'transparent' }]}
          />
        ))}
      </View>
      <View style={styles.pad}>
        {['1', '2', '3', '4', '5', '6', '7', '8', '9', '', '0', '⌫'].map((k, i) =>
          k === '' ? (
            <View key={i} style={styles.key} />
          ) : (
            <Pressable
              key={i}
              accessibilityRole="button"
              accessibilityLabel={k === '⌫' ? 'Delete' : k}
              onPress={() => press(k)}
              style={({ pressed }) => [styles.key, { backgroundColor: pressed ? t.accentTint : t.card, borderColor: t.line }]}
            >
              <Text style={[styles.keyText, { color: t.fg }]}>{k}</Text>
            </Pressable>
          )
        )}
      </View>
      {props.mode === 'setup' && bioAvailable ? (
        <View style={styles.row}>
          <Text style={{ color: t.fg, flex: 1 }}>Unlock with fingerprint or face</Text>
          <Switch value={bioOn} onValueChange={setBioOn} trackColor={{ true: t.accent }} />
        </View>
      ) : null}
      {props.mode === 'unlock' ? (
        <View style={styles.links}>
          {bioOn ? <Button kind="ghost" title="Use fingerprint or face" onPress={tryBiometrics} /> : null}
          <Button kind="ghost" title="Sign out" onPress={props.onSignOut} />
        </View>
      ) : props.onCancel ? (
        <View style={styles.links}>
          <Button kind="ghost" title="Cancel" onPress={props.onCancel} />
        </View>
      ) : null}
    </View>
  );
}

const styles = StyleSheet.create({
  wrap: { flex: 1, alignItems: 'center', justifyContent: 'center', padding: 24 },
  title: { fontSize: 22, fontWeight: '700', marginBottom: 6 },
  center: { textAlign: 'center', minHeight: 36 },
  dots: { flexDirection: 'row', gap: 16, marginVertical: 24 },
  dot: { width: 16, height: 16, borderRadius: 8, borderWidth: 2 },
  pad: { flexDirection: 'row', flexWrap: 'wrap', width: 264, justifyContent: 'center' },
  key: {
    width: 72,
    height: 72,
    margin: 8,
    borderRadius: 36,
    alignItems: 'center',
    justifyContent: 'center',
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: 'transparent',
  },
  keyText: { fontSize: 28, fontWeight: '500' },
  row: { flexDirection: 'row', alignItems: 'center', width: 264, marginTop: 16 },
  links: { flexDirection: 'row', gap: 8, marginTop: 16 },
});
