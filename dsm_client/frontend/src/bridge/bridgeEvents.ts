/* eslint-disable @typescript-eslint/no-explicit-any */
// path: src/bridge/bridgeEvents.ts
// SPDX-License-Identifier: Apache-2.0

import type { NativeSessionReport } from '../runtime/nativeSessionTypes';

export type BridgeEventMap = {
  'session.state': NativeSessionReport;
  'identity.ready': void;
  'wallet.refresh': { source: string; [k: string]: any };
  'wallet.bilateralAccepted': { commitmentHash: Uint8Array; counterpartyDeviceId: Uint8Array };
  'wallet.creditReceived': { source: string; tokenId?: string; amount?: bigint | string | number; nextBalance?: bigint | string | number; creditCount?: number };
  'dsm.deterministicSafety': { classification: string; message?: string };
  'contact.bleMapped': { address: string; deviceId?: string; genesisHash?: string };
  'contact.bleUpdated': { bleAddress?: string; alias?: string; deviceId?: string; genesisHash?: string };
  'bilateral.transferComplete': void;
  'env.config.error': { message: string };
  'bridge.error': { code?: number; message: string; debugB32: string };
  'inbox.open': { open: boolean };
  'inbox.updated': { newItems: number; source: string };
  // Rust's count of received transfers not yet looked at may have changed.
  'money.waiting': void;
  // Rust keeps a token a contact has added that it did not keep before.
  'contact.tokens': void;
  // The connected applications or the requests waiting for the player changed.
  'connect.changed': void;
  // Whether a proof job is running on this device.
  'proof.busy': { busy: boolean };
  'visibility.change': { state: DocumentVisibilityState };
  'ble.permission.error': { message: string };
  'ble.deviceFound': { address: string; name: string; rssi: number };
  'ble.scanStarted': void;
  'ble.scanStopped': void;
  'ble.deviceConnected': { address: string };
  'ble.deviceDisconnected': { address: string };
  'ble.connectionFailed': { reason: string };
  'ble.pairingStatus': { deviceId: string; status: string; message: string; bleAddress?: string };
  'deposit.completed': { depositId: string; amount: string };
  'wallet.exitCompleted': { source: string };
};

type Handler<T> = (payload: T) => void;

type EventKey = keyof BridgeEventMap;

class BridgeEventBus {
  private listeners = new Map<EventKey, Set<Handler<any>>>();

  on<K extends EventKey>(event: K, handler: Handler<BridgeEventMap[K]>): () => void {
    const set = this.listeners.get(event) ?? new Set();
    set.add(handler as Handler<any>);
    this.listeners.set(event, set);
    return () => this.off(event, handler);
  }

  off<K extends EventKey>(event: K, handler: Handler<BridgeEventMap[K]>): void {
    const set = this.listeners.get(event);
    if (!set) return;
    set.delete(handler as Handler<any>);
  }

  emit<K extends EventKey>(event: K, payload: BridgeEventMap[K]): void {
    const set = this.listeners.get(event);
    if (!set || set.size === 0) return;
    for (const handler of Array.from(set)) {
      try { (handler as Handler<BridgeEventMap[K]>)(payload); } catch {}
    }
  }
}

export const bridgeEvents = new BridgeEventBus();
