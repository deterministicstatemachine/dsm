// SPDX-License-Identifier: Apache-2.0
// path: src/components/screens/AppsScreen.tsx
// Apps (DSM Amendment A11) on the StateBoy frame: the Web2 applications this
// wallet is connected to. Scan an application's connect code, read what it
// asks for, approve it once; after that it can ask this wallet for what it
// was granted without the player switching back to the phone, and anything
// else waits here. Rust verifies every offer, keeps every grant and carries
// out every request; this screen renders what Rust answers. A code a link
// brought came from outside the wallet: the offer says so, and names the app
// Android recorded as having opened the link. The name an offer gives is its
// own; nothing checks it. A link that brings the code of an application this
// wallet is already connected to asks for no second connection: it opens what
// that application has waiting, and once the player has decided it the wallet
// steps back to the app that opened it (owner, 2026-11-19), as after a connect.
// Escrow terms an app carried (DSM Amendment A42) open the wallet's own escrow
// screen, filled in with them: the person checks and may change every term,
// and only what they approve there is locked.

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import * as connect from '../../dsm/connect';
import { useWallet } from '../../contexts/WalletContext';
import type { TokenOption } from '../common/TokenSelect';
import EscrowTab from './sofi/EscrowTab';
import { onConnectLink, takeConnectLink } from '../../dsm/connectLink';
import { returnToConnectCaller } from '../../dsm/WebViewBridge';
import { bridgeEvents } from '../../bridge/bridgeEvents';
import { encodeBase32Crockford } from '../../utils/textId';
import { Disclosure, Notice, ScreenFrame, ScreenTabs, middleTruncate } from '../common/ScreenFrame';
import { InfoTip } from '../common/InfoTip';
import { ScreenGuard } from '../common/ScreenGuard';

type AppsTab = 'apps' | 'waiting';

type Status = { kind: 'info' | 'success' | 'error'; text: string };

function messageOf(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function sameSession(a: Uint8Array, b: Uint8Array): boolean {
  return encodeBase32Crockford(a) === encodeBase32Crockford(b);
}

function short(bytes: Uint8Array): string {
  return middleTruncate(encodeBase32Crockford(bytes), 6, 4);
}

const OUTCOME_LABEL: Record<connect.LogEntry['outcome'], string> = {
  carriedOut: 'carried out',
  awaitingApproval: 'waiting for you',
  declined: 'declined',
  failed: 'failed',
};

function SessionCard({
  session,
  busy,
  onDisconnect,
}: {
  session: connect.Session;
  busy: boolean;
  onDisconnect: (s: connect.Session) => void;
}): React.JSX.Element {
  // The card shows the app, that it is connected, and Disconnect. What it was
  // granted, and what this wallet did for it, open from the header: they are
  // read in full on the approval screen.
  const [shown, setShown] = useState<'summary' | 'details'>('summary');
  const [entries, setEntries] = useState<connect.LogEntry[] | null>(null);
  const [logError, setLogError] = useState<string | null>(null);
  const loadLog = useCallback(async () => {
    try {
      setEntries(await connect.log(session.sessionId));
      setLogError(null);
    } catch (e: unknown) {
      setLogError(messageOf(e));
    }
  }, [session.sessionId]);
  return (
    <section className="sb-card" data-testid="connected-app">
      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
        <b style={{ flex: 1, minWidth: 0 }}>{session.displayName}</b>
        <span className="sb-hint" style={{ margin: 0 }}>{session.connected ? 'connected' : 'disconnected'}</span>
        <button
          type="button"
          className="sb-btn sb-btn--small"
          aria-expanded={shown === 'details'}
          aria-label={shown === 'details' ? `Hide ${session.displayName}'s details` : `Show ${session.displayName}'s details`}
          onClick={() => setShown(shown === 'details' ? 'summary' : 'details')}
        >
          {shown === 'details' ? '▴' : '▾'}
        </button>
      </div>
      {session.lastError !== '' && (
        <Notice kind="info">{session.lastError}</Notice>
      )}
      {shown === 'details' && (
      <>
      <div className="sb-hint sb-hint--tight">
        Account {short(session.peerDeviceId)} · {session.endpoint}
      </div>
      <ul className="sb-list">
        {session.scopeLines.map((line) => (
          <li key={line}>{line}</li>
        ))}
      </ul>
      {session.spent.length > 0 && (
        <div className="sb-hint">
          Spent under this grant:{' '}
          {session.spent.map((s) => `${s.spent} of ${s.total} ${s.symbol}`).join(', ')}
        </div>
      )}
      <div className="sb-hint">Requests handled: {session.lastSeq.toString()}</div>
      <Disclosure summary="What this wallet did for it">
        {logError !== null && <Notice kind="error">{logError}</Notice>}
        {entries === null ? (
          <button type="button" className="sb-btn sb-btn--small" onClick={loadLog}>
            Show
          </button>
        ) : entries.length === 0 ? (
          <div className="sb-hint">Nothing yet.</div>
        ) : (
          <ul className="sb-list">
            {entries.map((e) => (
              <li key={e.seq.toString()}>
                #{e.seq.toString()} {e.summary}: {OUTCOME_LABEL[e.outcome]}
                {e.detail !== '' ? ` (${e.detail})` : ''}
              </li>
            ))}
          </ul>
        )}
      </Disclosure>
      </>
      )}
      {session.connected && (
        <button
          type="button"
          className="sb-btn sb-btn--block"
          disabled={busy}
          onClick={() => onDisconnect(session)}
        >
          Disconnect
        </button>
      )}
    </section>
  );
}

export default function AppsScreen(): React.JSX.Element {
  const [tab, setTab] = useState<AppsTab>('apps');
  /// What is running, while something is: the buttons wait for it.
  const [running, setRunning] = useState<string | null>(null);
  const busy = running !== null;
  const [status, setStatus] = useState<Status | null>(null);
  const [sessions, setSessions] = useState<connect.Session[]>([]);
  const [waiting, setWaiting] = useState<connect.Pending[]>([]);
  // An app's escrow terms, open on the escrow screen while the person checks them.
  const [escrowFor, setEscrowFor] = useState<connect.Pending | null>(null);
  const { balances, refreshBalances } = useWallet();
  // The tokens the escrow screen offers, as SoFi offers them: held, by anchor.
  const tokenOptions: TokenOption[] = useMemo(
    () => balances
      .filter((b) => !!b.policyAnchorB32)
      .map((b) => ({ value: b.policyAnchorB32 as string, ticker: b.symbol, iconUrl: b.iconUrl, note: b.anchorFingerprint })),
    [balances],
  );
  const [code, setCode] = useState('');
  // The code a link from outside the wallet brought, while it is the one shown,
  // and the app Android recorded as having opened that link (null: it named none).
  const [linkedCode, setLinkedCode] = useState<string | null>(null);
  const [linkSender, setLinkSender] = useState<string | null>(null);
  const [offer, setOffer] = useState<connect.Preview | null>(null);
  // The connected application a link opened the wallet for, until what it has
  // waiting is decided; and the application whose requests are being taken in
  // right now, while they are.
  const [openedFor, setOpenedFor] = useState<connect.Session | null>(null);
  const [asking, setAsking] = useState<string | null>(null);
  /// A camera scan this screen started and has not heard back from. The
  /// camera answers on the shared `dsm-event` channel, so a result is this
  /// screen's only while it is waiting for one.
  const scanRef = useRef<'idle' | 'waiting'>('idle');

  const refresh = useCallback(async () => {
    try {
      const [listed, held] = await Promise.all([connect.list(), connect.pending()]);
      setSessions(listed.filter(session => session.connected));
      setWaiting(held);
    } catch (e: unknown) {
      setStatus({ kind: 'error', text: `Reading connected apps failed: ${messageOf(e)}` });
    }
  }, []);

  // A link from an app on this phone handed over a code. The code of an
  // application this wallet is connected to opens what that application has
  // waiting: its requests are taken in now, from the endpoint the wallet
  // connected to, never one the link names. Any other code fills the field,
  // and the player reads it as they would a pasted one.
  useEffect(() => {
    const show = () => {
      const linked = takeConnectLink();
      if (linked === null) return;
      const asCode = () => {
        setTab('apps');
        setOffer(null);
        setOpenedFor(null);
        setCode(linked.code);
        setLinkedCode(linked.code);
        setLinkSender(linked.sender);
        setStatus({
          kind: 'info',
          text: `A link from outside the wallet handed over a connect code${linked.sender !== null ? `, opened by ${linked.sender}` : ''}. READ it to see what it asks for.`,
        });
      };
      const asWaiting = (app: connect.Session) => {
        setTab('waiting');
        setOffer(null);
        setCode('');
        setLinkedCode(null);
        setLinkSender(null);
        setOpenedFor(app);
        setStatus({
          kind: 'info',
          text: `${linked.sender !== null ? linked.sender : 'An app your phone did not name'} opened the wallet for ${app.displayName}, which is connected. What it asks for is below: approve or decline it.`,
        });
        setAsking(app.displayName);
        connect.sync()
          .catch((e: unknown) => setStatus({ kind: 'error', text: `Checking ${app.displayName} failed: ${messageOf(e)}` }))
          .finally(() => {
            setAsking(null);
            return refresh();
          });
      };
      // A code Rust cannot place is shown as a code: reading it says why.
      connect.connectedBy(linked.code).then(
        (app) => (app === null ? asCode() : asWaiting(app)),
        asCode,
      );
    };
    show();
    return onConnectLink(show);
  }, [refresh]);

  // The sessions and waiting requests are read on opening the screen, and
  // again whenever Rust says they changed (`connect.changed`): never on a
  // timer.
  useEffect(() => {
    const read = () => {
      refresh().catch((e: unknown) =>
        setStatus({ kind: 'error', text: `Reading connected apps failed: ${messageOf(e)}` }),
      );
    };
    read();
    return bridgeEvents.on('connect.changed', read);
  }, [refresh]);

  const run = useCallback(
    async (what: string, f: () => Promise<string>) => {
      setRunning(what);
      setStatus({ kind: 'info', text: `${what}…` });
      try {
        setStatus({ kind: 'success', text: await f() });
      } catch (e: unknown) {
        setStatus({ kind: 'error', text: `${what} failed: ${messageOf(e)}` });
      } finally {
        setRunning(null);
        await refresh();
      }
    },
    [refresh],
  );

  const readCode = useCallback(
    (text: string) =>
      run('Reading the code', async () => {
        const read = await connect.preview(text);
        setOffer(read);
        return `${read.displayName} asks to connect. Read what it asks for, then approve or cancel.`;
      }),
    [run],
  );

  const scan = useCallback(async () => {
    if (scanRef.current === 'waiting') return;
    setStatus(null);
    scanRef.current = 'waiting';
    try {
      const { startNativeQrScannerViaRouter } = await import('../../dsm/WebViewBridge');
      await startNativeQrScannerViaRouter();
    } catch (e: unknown) {
      scanRef.current = 'idle';
      setStatus({ kind: 'error', text: `The camera could not be opened: ${messageOf(e)}` });
    }
  }, []);

  useEffect(() => {
    const onScanResult = (e: Event) => {
      const ce = e as CustomEvent<{ topic: string; payloadText?: string }>;
      if (ce.detail?.topic !== 'qr_scan_result' || scanRef.current !== 'waiting') return;
      scanRef.current = 'idle';
      const scanned = ce.detail.payloadText;
      // Empty: the scan was cancelled, or the camera read nothing.
      if (typeof scanned !== 'string' || !scanned.trim()) return;
      setCode(scanned.trim());
      readCode(scanned).catch((err: unknown) =>
        setStatus({ kind: 'error', text: `Reading the code failed: ${messageOf(err)}` }),
      );
    };
    window.addEventListener('dsm-event', onScanResult);
    return () => window.removeEventListener('dsm-event', onScanResult);
  }, [readCode]);

  const onApprove = () =>
    run('Connecting', async () => {
      if (offer === null) throw new Error('read a code first');
      const connected = await connect.approve(offer.offerDigest);
      const fromLink = linkedCode !== null && linkedCode === code;
      setOffer(null);
      setCode('');
      setLinkedCode(null);
      setLinkSender(null);
      // The app on this phone that sent the code is where the player goes on.
      // A host that cannot step back to it (iOS, until a return address is bound
      // to the session) answers that it did not, and the way back is the player's.
      if (fromLink && !(await returnToConnectCaller())) {
        return `Connected to ${connected.displayName}. Go back to the app that sent you here.`;
      }
      return `Connected to ${connected.displayName}.`;
    });

  const onDisconnect = (s: connect.Session) =>
    run('Disconnecting', async () => {
      await connect.disconnect(s.sessionId);
      setSessions(current => current.filter(session => encodeBase32Crockford(session.sessionId) !== encodeBase32Crockford(s.sessionId)));
      return `${s.displayName} is disconnected; it can ask for nothing more.`;
    });

  const onSync = () =>
    run('Checking connected apps', async () => {
      const synced = await connect.sync();
      return synced.length === 0
        ? 'No app is connected.'
        : `Checked ${synced.length} connected app${synced.length === 1 ? '' : 's'}.`;
    });

  /** The person's decision on `p`, and what came of it in words. Escrow terms are approved with `terms`. */
  const decide = async (p: connect.Pending, choice: 'approve' | 'decline', terms?: connect.EscrowTerms): Promise<string> => {
      const decided = await connect.respond(p.sessionId, p.seq, choice, terms);
      if (decided.outcome === 'failed') throw new Error(decided.line);
      // The app that opened the wallet for this is where the player goes on,
      // once nothing else of that application's is left for them to decide.
      if (openedFor !== null && sameSession(openedFor.sessionId, p.sessionId)) {
        const undecided = (await connect.pending()).filter((w) => sameSession(w.sessionId, p.sessionId) && !w.approved);
        if (undecided.length === 0) {
          setOpenedFor(null);
          if (!(await returnToConnectCaller())) {
            return `${decided.line} Go back to the app that sent you here.`;
          }
        }
      }
      return decided.line;
  };

  const onDecide = (p: connect.Pending, choice: 'approve' | 'decline') =>
    run(choice === 'approve' ? 'Approving' : 'Declining', () => decide(p, choice));

  /** Escrow terms decided on the escrow screen: it closes, and the Waiting list is read again. */
  const decideEscrow = async (p: connect.Pending, choice: 'approve' | 'decline', terms?: connect.EscrowTerms): Promise<string> => {
    const line = await decide(p, choice, terms);
    setEscrowFor(null);
    setStatus({ kind: 'success', text: line });
    await refresh();
    return line;
  };

  const tabs: ReadonlyArray<{ id: AppsTab; label: string }> = [
    { id: 'apps', label: 'Apps' },
    { id: 'waiting', label: waiting.length > 0 ? `Waiting (${waiting.length})` : 'Waiting' },
  ];

  return (
    <ScreenFrame
      title="Apps"
      className="apps-screen"
      info={(
        <InfoTip title="Apps">
          <p>Connect a Web2 app, such as a game, to this wallet. The app keeps running as it always does; what you own in it lives here, in this wallet.</p>
          <p><b>Connect</b>: scan the code the app shows. You see exactly what it asks for before you approve. Once approved, it can ask this wallet for those things without you switching back to the phone.</p>
          <p>Anything outside what you approved waits in <b>Waiting</b> for you to approve or decline. Disconnecting ends the grant.</p>
          <p>A connected app on this phone can send you here to decide what it asks for. Once you have decided, the wallet goes back to that app.</p>
          <p>An app never holds your keys. Everything you send, trade or receive goes through this wallet, checked exactly as if you did it yourself.</p>
        </InfoTip>
      )}
      actions={(
        <button
          type="button"
          className="sb-btn sb-btn--small"
          onClick={onSync}
          disabled={busy}
          title="Take in connected apps' requests now"
        >
          Check
        </button>
      )}
      tabs={<ScreenTabs tabs={tabs} active={tab} onChange={setTab} ariaLabel="Apps sections" />}
      banner={status ? (
        <Notice banner kind={status.kind} onClose={() => setStatus(null)}>{status.text}</Notice>
      ) : null}
    >
      {tab === 'apps' && (
        <div className="apps-tab">
          {offer === null ? (
            <section className="sb-card">
              <div className="sb-field">
                <label htmlFor="connect-code">Connect an app</label>
                <input
                  id="connect-code"
                  type="text"
                  className="sb-input sb-input--mono sb-input--small"
                  placeholder="dsm:connect/v1:…"
                  value={code}
                  onChange={(e) => setCode(e.target.value)}
                  autoCorrect="off"
                  autoCapitalize="none"
                />
              </div>
              <div className="sb-row">
                <button type="button" className="sb-btn" disabled={busy} onClick={scan}>
                  SCAN CODE
                </button>
                <button
                  type="button"
                  className="sb-btn sb-btn--primary"
                  disabled={busy || code.trim() === ''}
                  onClick={() => readCode(code)}
                >
                  READ
                </button>
              </div>
            </section>
          ) : (
            <section className="sb-card" data-testid="connect-offer">
              {/* Approving grants an app standing access: no other app's window may sit over it. */}
              <ScreenGuard kind="confirm" />
              <b>{offer.displayName}</b> asks to connect. That is the name it gives itself.
              <div className="sb-hint sb-hint--tight">
                Account {short(offer.appDeviceId)} · {offer.endpoint}
              </div>
              {linkedCode !== null && linkedCode === code ? (
                <div data-testid="connect-offer-origin">
                  <Notice kind="error">
                    This code came from outside the wallet: a link opened by{' '}
                    {linkSender !== null ? <b>{linkSender}</b> : 'an app your phone did not name'}.
                    Any app or web page can open such a link. Approve only if you opened it yourself, from the app you mean to connect.
                  </Notice>
                </div>
              ) : null}
              <p className="sb-hint">If you approve, it can do these without asking you again:</p>
              <ul className="sb-list">
                {offer.scopeLines.map((line) => (
                  <li key={line}>{line}</li>
                ))}
              </ul>
              <p className="sb-hint">Anything else waits here for you. It never holds your keys.</p>
              <div className="sb-row">
                <button type="button" className="sb-btn" disabled={busy} onClick={() => setOffer(null)}>
                  CANCEL
                </button>
                <button type="button" className="sb-btn sb-btn--primary" disabled={busy} onClick={onApprove}>
                  APPROVE
                </button>
              </div>
            </section>
          )}
          {sessions.length === 0 ? (
            <p className="sb-hint">No app is connected yet.</p>
          ) : (
            sessions.map((s) => (
              <SessionCard
                key={encodeBase32Crockford(s.sessionId)}
                session={s}
                busy={busy}
                onDisconnect={onDisconnect}
              />
            ))
          )}
        </div>
      )}
      {tab === 'waiting' && escrowFor !== null && escrowFor.escrowTerms !== undefined && (
        <div className="waiting-tab" data-testid="connect-escrow-terms">
          {/* Locking is irreversible: no other app's window may sit over it. */}
          <ScreenGuard kind="confirm" />
          <button type="button" className="sb-btn sb-btn--small" disabled={busy} onClick={() => setEscrowFor(null)}>
            BACK TO WAITING
          </button>
          <EscrowTab
            key={`${encodeBase32Crockford(escrowFor.sessionId)}:${escrowFor.seq.toString()}`}
            tokenOptions={tokenOptions}
            onMoved={refreshBalances}
            asked={{
              appName: escrowFor.displayName,
              terms: escrowFor.escrowTerms,
              onApprove: (terms) => decideEscrow(escrowFor, 'approve', terms),
              onDecline: () => decideEscrow(escrowFor, 'decline'),
            }}
          />
        </div>
      )}
      {tab === 'waiting' && escrowFor === null && (
        <div className="waiting-tab">
          {/* Each approval here is irreversible: no other app's window may sit over them. */}
          {waiting.length > 0 ? <ScreenGuard kind="confirm" /> : null}
          {waiting.length === 0 ? (
            <p className="sb-hint">
              {asking !== null ? `Asking ${asking} what it has for you…` : 'Nothing is waiting for you.'}
            </p>
          ) : (
            waiting.map((p) => (
              <section className="sb-card" key={`${encodeBase32Crockford(p.sessionId)}:${p.seq.toString()}`}>
                <b>{p.displayName}</b>: {p.summary}
                <div className="sb-hint">Outside what you approved: {p.reason}</div>
                {p.approved && (
                  <div className="sb-hint">Approved. It is carried out once your relationship with {p.displayName} settles.</div>
                )}
                <div className="sb-row">
                  <button type="button" className="sb-btn" disabled={busy} onClick={() => onDecide(p, 'decline')}>
                    DECLINE
                  </button>
                  {!p.approved && p.escrowTerms !== undefined && (
                    <button type="button" className="sb-btn sb-btn--primary" disabled={busy} onClick={() => setEscrowFor(p)}>
                      CHECK AND LOCK
                    </button>
                  )}
                  {!p.approved && p.escrowTerms === undefined && (
                    <button type="button" className="sb-btn sb-btn--primary" disabled={busy} onClick={() => onDecide(p, 'approve')}>
                      APPROVE
                    </button>
                  )}
                </div>
              </section>
            ))
          )}
        </div>
      )}
    </ScreenFrame>
  );
}
