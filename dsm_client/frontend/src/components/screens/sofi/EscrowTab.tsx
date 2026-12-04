// SPDX-License-Identifier: Apache-2.0
// SoFi's Escrow tab: lock a stake of one of your tokens in an escrow vault,
// see your escrow vaults and what their verdict cells hold, sign or decide an
// outcome you decide, and release a stake an outcome pays you. It explains the
// mechanics only: what an escrow is for is the business of the app that uses
// it. Rust names every party's keys, orders the terms, checks every field and
// answers every state shown here (SoFi §19.9, Amendment S21). A party is
// named here as a payment's recipient is in Send (audit 2026-10-18, SA-158):
// by its name and its device's fingerprint, with any other party that goes by
// the same name said to, and the stake is locked only from a review of who
// decides and who is paid.
//
// A connected app may carry escrow terms a person typed into its page (DSM
// Amendment A42). The app is an input device for this wallet, like a keyboard:
// this same screen opens filled in with what it carried, the person sees and
// may change every term, signer and recipient, and the stake is locked only
// when they approve it here, on the terms they approved.

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import * as escrow from '../../../dsm/escrow';
import type { EscrowTerms } from '../../../dsm/connect';
import type { PositionResult } from '../../../dsm/sofi';
import { decodeBase32Crockford, encodeBase32Crockford } from '../../../utils/textId';
import { useContacts } from '../../../contexts/ContactsContext';
import { Disclosure, Notice, middleTruncate } from '../../common/ScreenFrame';
import { TokenSelect, type TokenOption } from '../../common/TokenSelect';
import { copyText } from '../../../utils/anchorDisplay';
import { contactsNamed, deviceFingerprint, sameName } from '../../../domain/displayName';
import ConfirmModal from '../../ConfirmModal';

type Status = { kind: 'info' | 'success' | 'error'; text: string };

/** A party the user can name: this device, or a contact, by its device id (Base32) and that id's fingerprint. */
type Party = { id: string; label: string; fingerprint: string };

/** This device's name among the parties. */
const THIS_DEVICE = 'This device';

/** What a party an app named is called when it is neither this device nor a contact. */
const NOT_A_CONTACT = 'Not one of your contacts';

/** A party as the form and the review name it: its name, then its device. */
function partyName(p: Party): string {
  return `${p.label}, device ${p.fingerprint}`;
}

/**
 * An outcome as the user fills it in. `sent` is the label's bytes as a
 * connected app carried them, and how they were shown: while the label still
 * reads so, those bytes are what is locked.
 */
type OutcomeRow = { key: number; label: string; decidedBy: string[]; pays: string; sent?: Sent };

/** Bytes a connected app carried, and the text they were shown as. */
type Sent = { text: string; bytes: Uint8Array };

/** Escrow terms a connected app carried, waiting for the person here. */
export type Asked = {
  /** The app's name, as it gives it. */
  appName: string;
  terms: EscrowTerms;
  /** Lock `terms`, exactly as the person approved them. Answers what was done. */
  onApprove: (terms: EscrowTerms) => Promise<string>;
  /** Decline the app's request: nothing is locked. */
  onDecline: () => Promise<string>;
};

function messageOf(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

const utf8 = new TextEncoder();
const fromUtf8 = new TextDecoder();

/** An outcome as text where its bytes are text, else in Base32. */
function outcomeText(bytes: Uint8Array): string {
  const text = fromUtf8.decode(bytes);
  const back = utf8.encode(text);
  const isText = back.length === bytes.length && back.every((b, i) => b === bytes[i]);
  return isText ? text : encodeBase32Crockford(bytes);
}

/** Base32 the user entered or picked, as bytes; Rust checks what they must be. */
function idBytes(what: string, text: string): Uint8Array {
  try {
    return decodeBase32Crockford(text.trim());
  } catch (e) {
    throw new Error(`${what}: ${messageOf(e)}`);
  }
}

function verdictWords(v: escrow.EscrowVerdict): string {
  switch (v.state) {
    case 'none': return 'No outcome decided yet';
    case 'leaderHeld': return `Decided, not final yet: ${outcomeText(v.outcome)}`;
    case 'preserved': return `Decided and copied, not final yet: ${outcomeText(v.outcome)}`;
    case 'final': return `Final: ${outcomeText(v.outcome)}`;
  }
}

function releaseWords(r: PositionResult): string {
  switch (r.state) {
    case 'realized': return `Released at position ${r.position}`;
    case 'void': return 'Void: nothing moved';
    case 'invalid': return 'Invalid: the release does not validate';
    case 'retriesExhausted': return 'Network retries ran out; resolve again later';
  }
}

let rowKeys = 0;
const newRow = (): OutcomeRow => ({ key: rowKeys++, label: '', decidedBy: [], pays: '' });

/**
 * Bytes a connected app sent, as the form shows them: as text where they are
 * text a screen shows whole, else in Base32, so no hidden or reordering
 * character of the app's changes what the person reads.
 */
function sentOf(bytes: Uint8Array): Sent {
  const text = outcomeText(bytes);
  return { text: HIDDEN.test(text.replace(/[\n\t]/g, '')) ? encodeBase32Crockford(bytes) : text, bytes };
}

/** A character a screen shows as nothing or uses to reorder text. Line breaks and tabs are shown, so they are taken out first. */
const HIDDEN = /[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}\u2800\u{1D159}]/u;

/** The bytes a field stands for: what the app sent while it still reads as sent, else the text typed. */
function bytesOf(text: string, sent: Sent | undefined): Uint8Array {
  return sent !== undefined && sent.text === text ? sent.bytes : utf8.encode(text);
}

const sameBytes = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);

/** The outcome rows a connected app's terms open with. */
function rowsOf(terms: EscrowTerms): OutcomeRow[] {
  return terms.outcomes.map((o) => {
    const sent = sentOf(o.outcome);
    return {
      key: rowKeys++,
      label: sent.text,
      decidedBy: o.decidedBy.map((d) => encodeBase32Crockford(d)),
      pays: encodeBase32Crockford(o.pays),
      sent,
    };
  });
}

/** What the person changed from the terms the app sent, in words; empty when nothing. */
function changesFrom(sent: EscrowTerms, mine: EscrowTerms): string[] {
  const changed: string[] = [];
  if (!sameBytes(sent.token, mine.token)) changed.push('the token');
  if (sent.amountEntered !== mine.amountEntered) changed.push('the amount');
  if (!sameBytes(sent.external, mine.external)) changed.push('the agreement');
  const same = sent.outcomes.length === mine.outcomes.length && sent.outcomes.every((o, i) => {
    const m = mine.outcomes[i];
    return sameBytes(o.outcome, m.outcome) && sameBytes(o.pays, m.pays)
      && o.decidedBy.length === m.decidedBy.length && o.decidedBy.every((d, j) => sameBytes(d, m.decidedBy[j]));
  });
  if (!same) changed.push('the outcomes');
  return changed;
}

type CardProps = {
  vault: escrow.EscrowVault;
  verdict: escrow.EscrowVerdict | undefined;
  busy: boolean;
  onVerdict: () => void;
  onSign: (outcome: Uint8Array) => void;
  onDecide: (outcome: Uint8Array) => void;
  onRelease: () => void;
  onCopy: (what: string, text: string) => void;
};

function VaultCard({ vault, verdict, busy, onVerdict, onSign, onDecide, onRelease, onCopy }: CardProps): React.JSX.Element {
  const id = encodeBase32Crockford(vault.vaultId);
  const cell = encodeBase32Crockford(vault.verdictCell);
  const active = vault.status === 'active';
  const paysThisDevice = vault.outcomes.some((o) => o.paysThisDevice);
  return (
    <section className="sb-card" aria-label={`Escrow vault ${middleTruncate(id, 6, 4)}`}>
      <div className="sb-card__title">
        {active ? `${vault.amountDisplay} ${vault.tokenSymbol}` : `Released · ${vault.tokenSymbol}`}
      </div>
      <div className="sb-kv">
        <span className="sb-kv__k">Vault</span>
        <span className="sb-kv__v sb-kv__v--mono">{middleTruncate(id, 8, 6)}</span>
      </div>
      <div className="sb-kv">
        <span className="sb-kv__k">{vault.decidedByProgram === undefined ? 'Verdict cell' : 'Match cell'}</span>
        <span className="sb-kv__v sb-kv__v--mono">{middleTruncate(cell, 8, 6)}</span>
      </div>
      {vault.decidedByProgram !== undefined && (
        <>
          <div className="sb-kv">
            <span className="sb-kv__k">Decided by</span>
            <span className="sb-kv__v">program {vault.decidedByProgram}</span>
          </div>
          <p className="sb-hint sb-hint--tight">
            No referee: the outcome is computed from both players&apos; signed moves.
          </p>
        </>
      )}
      {vault.outcomes.map((o) => {
        const text = outcomeText(o.outcome);
        return (
          <React.Fragment key={text}>
            <div className="sb-kv">
              <span className="sb-kv__k">
                {text}
                {o.decidedByThisDevice && <span className="sb-tag" style={{ marginLeft: 6 }}>you decide</span>}
                {o.paysThisDevice && <span className="sb-tag" style={{ marginLeft: 6 }}>pays you</span>}
              </span>
            </div>
            {active && o.decidedByThisDevice && (
              <div className="sb-actions" style={{ margin: '4px 0 8px' }}>
                <button type="button" className="sb-btn sb-btn--small" aria-label={`Sign ${text}`} onClick={() => onSign(o.outcome)} disabled={busy}>
                  Sign
                </button>
                <button type="button" className="sb-btn sb-btn--small sb-btn--primary" aria-label={`Decide ${text}`} onClick={() => onDecide(o.outcome)} disabled={busy}>
                  Decide
                </button>
              </div>
            )}
          </React.Fragment>
        );
      })}
      {verdict !== undefined && <p className="sb-hint">{verdictWords(verdict)}</p>}
      {active && paysThisDevice && (
        <button type="button" className="sb-btn sb-btn--primary sb-btn--block" style={{ marginTop: 8 }} onClick={onRelease} disabled={busy}>
          Release
        </button>
      )}
      <div className="sb-actions" style={{ margin: '8px 0 0' }}>
        <button type="button" className="sb-btn" onClick={() => onCopy('Verdict cell', cell)}>Copy cell</button>
        <button type="button" className="sb-btn" onClick={onVerdict} disabled={busy}>Check outcome</button>
      </div>
    </section>
  );
}

type Props = {
  /** The held tokens that carry an anchor, as SoFi offers them. */
  tokenOptions: TokenOption[];
  /** After a stake moved: the wallet reads its balances again. */
  onMoved: () => Promise<void>;
  /** Escrow terms a connected app carried: the form opens with them, and only the lock form is shown. */
  asked?: Asked;
};

export default function EscrowTab({ tokenOptions, onMoved, asked }: Props): React.JSX.Element {
  const { contacts } = useContacts();
  const [me, setMe] = useState<escrow.EscrowParty | null>(null);
  const [mine, setMine] = useState<escrow.EscrowVault[] | null>(null);
  const [searched, setSearched] = useState<Uint8Array | null>(null);
  const [found, setFound] = useState<escrow.EscrowVault[] | null>(null);
  const [verdicts, setVerdicts] = useState<Record<string, escrow.EscrowVerdict>>({});
  const [busy, setBusy] = useState<string | null>(null);
  const [status, setStatus] = useState<Status | null>(null);

  // The lock form, filled in with a connected app's terms when it carried some.
  const [token, setToken] = useState(() => (asked === undefined ? '' : encodeBase32Crockford(asked.terms.token)));
  const [amount, setAmount] = useState(() => (asked === undefined ? '' : asked.terms.amountEntered));
  const sentAgreement = useMemo(() => (asked === undefined ? undefined : sentOf(asked.terms.external)), [asked]);
  const [agreement, setAgreement] = useState(() => (sentAgreement === undefined ? '' : sentAgreement.text));
  const [rows, setRows] = useState<OutcomeRow[]>(() => (asked === undefined ? [newRow()] : rowsOf(asked.terms)));
  const [linked, setLinked] = useState('');
  const [created, setCreated] = useState<escrow.EscrowLocked | null>(null);
  const [cell, setCell] = useState('');
  /** The review shown before the stake is locked, as it was when asked for; none while the form is open. */
  const [reviewing, setReviewing] = useState<string | null>(null);

  const myId = me === null ? null : encodeBase32Crockford(me.deviceId);
  const parties: Party[] = useMemo(() => {
    const known: Party[] = [
      ...(myId === null ? [] : [{ id: myId, label: THIS_DEVICE, fingerprint: deviceFingerprint(myId) }]),
      ...contacts.map((c) => ({ id: c.deviceId, label: c.alias, fingerprint: deviceFingerprint(c.deviceId) })),
    ];
    // A device an app's terms name that is neither this one nor a contact is
    // shown too, said to be so: the person sees every party the app named.
    const named = asked === undefined ? [] : asked.terms.outcomes.flatMap((o) => [...o.decidedBy, o.pays]);
    const strangers = [...new Set(named.map((d) => encodeBase32Crockford(d)))]
      .filter((id) => !known.some((p) => p.id === id))
      .map((id) => ({ id, label: NOT_A_CONTACT, fingerprint: deviceFingerprint(id) }));
    return [...known, ...strangers];
  }, [myId, contacts, asked]);

  /** The other parties that go by `p`'s name: contacts by alias or details, and this device by its own. */
  const namesakesOf = useCallback((p: Party): Party[] => {
    const named = new Set(contactsNamed(contacts, p.label, p.id).map((c) => c.deviceId));
    return parties.filter((q) => q.id !== p.id && (q.id === myId ? sameName(THIS_DEVICE, p.label) : named.has(q.id)));
  }, [contacts, parties, myId]);

  /** What the form and the review say of a party: its name and device, and its namesakes by theirs. */
  const partyWords = useCallback((id: string): string => {
    const p = parties.find((q) => q.id === id);
    if (p === undefined) return `device ${deviceFingerprint(id)}`;
    const namesakes = namesakesOf(p);
    const shared = namesakes.length > 0
      ? ` (also named ${p.label}: ${namesakes.map((q) => q.fingerprint).join(', ')})`
      : '';
    return `${partyName(p)}${shared}`;
  }, [parties, namesakesOf]);

  // This device as a party, then the escrow vaults it locked.
  useEffect(() => {
    const load = async () => {
      try {
        setMe(await escrow.party());
        setMine(await escrow.vaults());
      } catch (e) {
        setStatus({ kind: 'error', text: `Escrow: ${messageOf(e)}` });
      }
    };
    load();
  }, []);

  /**
   * Do `f` and say what it answered as soon as it answers. `then` reads what
   * is shown again afterwards: a stake that moved is said to have moved
   * before its lists are read again, and a failed re-read is said to be the
   * re-read's, never the step's.
   */
  const run = useCallback(async (what: string, f: () => Promise<string>, then?: () => Promise<void>) => {
    setBusy(what);
    setStatus({ kind: 'info', text: `${what}…` });
    try {
      const said = await f();
      setStatus({ kind: 'success', text: said });
      if (then !== undefined) {
        try {
          await then();
        } catch (e) {
          setStatus({ kind: 'error', text: `${said}. Reading the vaults again failed: ${messageOf(e)}` });
        }
      }
    } catch (e) {
      setStatus({ kind: 'error', text: `${what} failed: ${messageOf(e)}` });
    } finally {
      setBusy(null);
    }
  }, []);

  /** Read the vaults shown again, as Rust now holds them. */
  const reread = useCallback(async () => {
    setMine(await escrow.vaults());
    if (searched !== null) setFound(await escrow.locked(searched));
  }, [searched]);
  /** After a stake moved: the vaults shown, then the balances, whether or not the vaults were read. */
  const moved = useCallback(async () => {
    try {
      await reread();
    } finally {
      await onMoved();
    }
  }, [reread, onMoved]);

  const setRow = (key: number, patch: Partial<OutcomeRow>) =>
    setRows((rs) => rs.map((r) => (r.key === key ? { ...r, ...patch } : r)));
  const toggleDecider = (key: number, id: string) =>
    setRows((rs) => rs.map((r) => {
      if (r.key !== key) return r;
      const decidedBy = r.decidedBy.includes(id) ? r.decidedBy.filter((d) => d !== id) : [...r.decidedBy, id];
      return { ...r, decidedBy };
    }));

  const filled = token !== '' && amount.trim() !== '' && agreement !== ''
    && rows.every((r) => r.label !== '' && r.decidedBy.length > 0 && r.pays !== '');

  /**
   * What the review asks: the stake, then each outcome with the parties who
   * decide it and the party it pays, each by name and device.
   */
  const review = (): string => {
    const ticker = tokenOptions.find((o) => o.value === token)?.ticker;
    const outcomes = rows.map((r, i) =>
      `Outcome ${i + 1}, "${r.label}": decided by ${r.decidedBy.map(partyWords).join(' and ')}; pays ${partyWords(r.pays)}.`);
    const link = linked.trim() === '' ? [] : [`Linked to vault ${linked.trim()}.`];
    const lock = `Lock ${amount.trim()} ${ticker === undefined ? token : ticker} in an escrow vault?`;
    if (asked === undefined) return [lock, ...outcomes, ...link].join(' ');
    let said: string;
    try {
      const changed = changesFrom(asked.terms, formTerms());
      said = changed.length === 0
        ? `These are the terms ${asked.appName} sent, unchanged.`
        : `You changed ${changed.join(', ')} from what ${asked.appName} sent.`;
    } catch (e) {
      said = `These terms could not be compared with what ${asked.appName} sent: ${messageOf(e)}.`;
    }
    return [lock, ...outcomes, said].join(' ');
  };

  const onDecline = () => {
    if (asked !== undefined) run('Decline', asked.onDecline);
  };
  const heldToken = token === '' || tokenOptions.some((o) => o.value === token);

  /** The terms as the form holds them now: what is locked. */
  const formTerms = (): EscrowTerms => ({
    external: bytesOf(agreement, sentAgreement),
    token: idBytes('the token', token),
    amountEntered: amount.trim(),
    outcomes: rows.map((r) => ({
      outcome: bytesOf(r.label, r.sent),
      decidedBy: r.decidedBy.map((id) => idBytes('a party', id)),
      pays: idBytes('the payee', r.pays),
    })),
  });

  const onLock = () => run('Lock stake', async () => {
    if (asked !== undefined) return asked.onApprove(formTerms());
    const done = await escrow.lock({
      external: utf8.encode(agreement),
      token: idBytes('the token', token),
      amountEntered: amount,
      outcomes: rows.map((r) => ({
        outcome: utf8.encode(r.label),
        decidedBy: r.decidedBy.map((id) => idBytes('a party', id)),
        pays: idBytes('the payee', r.pays),
      })),
      linkedVaultId: linked.trim() === '' ? undefined : idBytes('the linked vault', linked),
    });
    setCreated(done);
    return `Locked in vault ${middleTruncate(encodeBase32Crockford(done.vaultId), 8, 6)}`;
  }, moved);

  const keyOf = (v: escrow.EscrowVault) => encodeBase32Crockford(v.vaultId);
  const remember = (v: escrow.EscrowVault, got: escrow.EscrowVerdict) =>
    setVerdicts((held) => ({ ...held, [keyOf(v)]: got }));

  const onVerdict = (v: escrow.EscrowVault) => run('Check outcome', async () => {
    const got = await escrow.verdict(v.vaultId);
    remember(v, got);
    return verdictWords(got);
  });
  const onSign = (v: escrow.EscrowVault, outcome: Uint8Array) => run(`Sign ${outcomeText(outcome)}`, async () => {
    await escrow.sign(v.vaultId, outcome);
    return `Signed ${outcomeText(outcome)}`;
  });
  const onDecide = (v: escrow.EscrowVault, outcome: Uint8Array) => run(`Decide ${outcomeText(outcome)}`, async () => {
    const got = await escrow.decide(v.vaultId, outcome);
    remember(v, got);
    return verdictWords(got);
  }, reread);
  const onRelease = (v: escrow.EscrowVault) => run(
    'Release',
    async () => releaseWords(await escrow.release(v.vaultId)),
    moved,
  );
  const onFind = () => run('Find', async () => {
    const at = idBytes('the verdict cell', cell);
    const got = await escrow.locked(at);
    setSearched(at);
    setFound(got);
    return `${got.length} escrow vault${got.length === 1 ? '' : 's'} on this verdict cell`;
  });
  const onCopy = (what: string, text: string) => {
    copyText(text).then(
      (copied) => setStatus(copied ? { kind: 'success', text: `${what} copied` } : { kind: 'error', text: `${what}: copying failed` }),
      (e: unknown) => setStatus({ kind: 'error', text: `${what}: ${messageOf(e)}` }),
    );
  };

  const card = (v: escrow.EscrowVault) => (
    <VaultCard
      key={keyOf(v)}
      vault={v}
      verdict={verdicts[keyOf(v)]}
      busy={busy !== null}
      onVerdict={() => onVerdict(v)}
      onSign={(o) => onSign(v, o)}
      onDecide={(o) => onDecide(v, o)}
      onRelease={() => onRelease(v)}
      onCopy={onCopy}
    />
  );

  return (
    <div className="escrow-tab">
      {status && <Notice kind={status.kind} onClose={() => setStatus(null)}>{status.text}</Notice>}

      {asked === undefined ? (
        <p className="sb-hint">
          Lock a stake of one of your tokens in an escrow vault. Its terms list outcomes, and each names who decides
          it and who it pays. The vault keeps the hash of the agreed text, never the text. Once an outcome is
          decided, the party it pays releases the whole stake, once. An app that uses escrow tells you what to enter.
        </p>
      ) : (
        <Notice kind="info">
          <b>{asked.appName}</b> sent these escrow terms, as they were typed into it. Nothing is locked until you
          approve here. Check every term: you can change any of them, and what you approve is what is locked.
        </Notice>
      )}

      {asked === undefined && (
        <>
          <section className="sb-card">
            <div className="sb-card__title">Your escrow vaults</div>
            {mine === null && <p className="sb-hint">Reading…</p>}
            {mine !== null && mine.length === 0 && <p className="sb-hint">No escrow vaults yet.</p>}
          </section>
          {mine !== null && mine.map(card)}
        </>
      )}

      {asked === undefined && created && (
        <section className="sb-card sb-card--dark">
          <div className="sb-card__title">Escrow vault locked</div>
          <div className="sb-kv">
            <span className="sb-kv__k">Vault</span>
            <span className="sb-kv__v sb-kv__v--mono">{middleTruncate(encodeBase32Crockford(created.vaultId), 8, 6)}</span>
          </div>
          <div className="sb-kv">
            <span className="sb-kv__k">Verdict cell</span>
            <span className="sb-kv__v sb-kv__v--mono">{middleTruncate(encodeBase32Crockford(created.verdictCell), 8, 6)}</span>
          </div>
          <p className="sb-hint">
            The verdict cell finds every vault bound to this agreement and these outcomes: give it to the other parties.
          </p>
          <div className="sb-actions" style={{ margin: '8px 0 0' }}>
            <button type="button" className="sb-btn" onClick={() => onCopy('Verdict cell', encodeBase32Crockford(created.verdictCell))}>Copy cell</button>
            <button type="button" className="sb-btn sb-btn--primary" onClick={() => setCreated(null)}>OK</button>
          </div>
        </section>
      )}

      <section className="sb-card">
        <div className="sb-card__title">{asked === undefined ? 'Lock a stake' : `Escrow from ${asked.appName}`}</div>
        {!heldToken && (
          <Notice kind="error">
            The token {asked?.appName ?? 'this'} named, {middleTruncate(token, 6, 4)}, is not one you hold. Choose one you hold, or decline.
          </Notice>
        )}
        <div className="sb-field">
          <label htmlFor="escrow-amount">Stake</label>
          <div className="sb-input-row">
            <input
              id="escrow-amount"
              type="text"
              inputMode="decimal"
              className="sb-input sb-input--mono"
              placeholder="0"
              value={amount}
              onChange={(e) => setAmount(e.target.value)}
            />
            <TokenSelect label="Stake token" className="sb-tokensel--inline" value={token} options={tokenOptions} onChange={setToken} placeholder="Token" />
          </div>
        </div>
        <div className="sb-field">
          <label htmlFor="escrow-agreement">Agreement, exactly as every party has it</label>
          <textarea
            id="escrow-agreement"
            className="sb-input sb-input--mono"
            rows={3}
            value={agreement}
            onChange={(e) => setAgreement(e.target.value)}
          />
        </div>
        <p className="sb-hint sb-hint--tight">
          Every vault locked on the same agreement and the same outcomes shares one verdict.
        </p>

        {rows.map((r, i) => (
          <div key={r.key} style={{ borderTop: '1px dashed var(--border)', paddingTop: 8, marginBottom: 8 }}>
            <div className="sb-field">
              <label htmlFor={`escrow-outcome-${r.key}`}>Outcome {i + 1}</label>
              <input
                id={`escrow-outcome-${r.key}`}
                type="text"
                className="sb-input"
                value={r.label}
                onChange={(e) => setRow(r.key, { label: e.target.value })}
              />
            </div>
            <div className="sb-field" role="group" aria-label={`Outcome ${i + 1} decided by`}>
              <span className="sb-label">Decided by</span>
              {parties.map((p) => (
                <label key={p.id} className="sb-hint" style={{ display: 'block' }}>
                  <input
                    type="checkbox"
                    aria-label={`Outcome ${i + 1} decided by ${partyName(p)}`}
                    checked={r.decidedBy.includes(p.id)}
                    onChange={() => toggleDecider(r.key, p.id)}
                  />
                  {' '}{p.label} <span className="sb-mono">{p.fingerprint}</span>
                </label>
              ))}
            </div>
            {/* A party the app named that the wallet does not know: escrow.lock names only this device and contacts. */}
            {[...new Set([...r.decidedBy, r.pays])].filter((id) => parties.some((p) => p.id === id && p.label === NOT_A_CONTACT)).map((id) => (
              <Notice key={`stranger-${id}`} kind="error">
                Device {deviceFingerprint(id)} is not one of your contacts. An escrow names only this device and your
                contacts: add it as a contact first, or choose another party.
              </Notice>
            ))}
            <div className="sb-field">
              <label htmlFor={`escrow-pays-${r.key}`}>Pays</label>
              <select
                id={`escrow-pays-${r.key}`}
                className="sb-input sb-input--small"
                value={r.pays}
                onChange={(e) => setRow(r.key, { pays: e.target.value })}
              >
                <option value="">Choose who it pays</option>
                {parties.map((p) => <option key={p.id} value={p.id}>{partyName(p)}</option>)}
              </select>
            </div>
            {/* A chosen party another party shares a name with: said here, by each one's device. */}
            {[...new Set([...r.decidedBy, r.pays])].flatMap((id) => {
              const p = parties.find((q) => q.id === id);
              const namesakes = p === undefined ? [] : namesakesOf(p);
              return p === undefined || namesakes.length === 0 ? [] : [(
                <Notice key={id} kind="error">
                  Also named {p.label}: {namesakes.map((q) => q.fingerprint).join(', ')}. You chose device {p.fingerprint}.
                </Notice>
              )];
            })}
            {rows.length > 1 && (
              <button type="button" className="sb-btn sb-btn--small" onClick={() => setRows((rs) => rs.filter((x) => x.key !== r.key))}>
                Remove outcome {i + 1}
              </button>
            )}
          </div>
        ))}
        <button type="button" className="sb-btn sb-btn--block" onClick={() => setRows((rs) => [...rs, newRow()])}>
          Add outcome
        </button>
        <p className="sb-hint sb-hint--tight">
          An outcome decided by more than one party is decided once each of them has signed it.
        </p>

        {asked === undefined && <Disclosure summary="Link to another escrow vault" className="escrow-linked">
          <div className="sb-field">
            <label htmlFor="escrow-linked">Linked vault id</label>
            <input
              id="escrow-linked"
              type="text"
              className="sb-input sb-input--mono sb-input--small"
              value={linked}
              onChange={(e) => setLinked(e.target.value)}
            />
          </div>
          <p className="sb-hint sb-hint--tight">The stake is locked only once that vault is active on the same verdict cell.</p>
        </Disclosure>}

        <button
          type="button"
          className="sb-btn sb-btn--primary sb-btn--block"
          onClick={() => setReviewing(review())}
          disabled={busy !== null || !filled}
        >
          Lock stake
        </button>
        {asked !== undefined && (
          <button type="button" className="sb-btn sb-btn--block" style={{ marginTop: 8 }} onClick={onDecline} disabled={busy !== null}>
            Decline
          </button>
        )}
      </section>
      <ConfirmModal
        visible={reviewing !== null}
        title="Lock stake"
        message={reviewing === null ? '' : reviewing}
        onConfirm={() => { setReviewing(null); onLock(); }}
        onCancel={() => setReviewing(null)}
      />

      {asked === undefined && <section className="sb-card">
        <div className="sb-card__title">Escrow vaults by verdict cell</div>
        <div className="sb-field">
          <label htmlFor="escrow-cell">Verdict cell</label>
          <input
            id="escrow-cell"
            type="text"
            className="sb-input sb-input--mono"
            value={cell}
            onChange={(e) => setCell(e.target.value)}
          />
        </div>
        <button type="button" className="sb-btn sb-btn--block" onClick={onFind} disabled={busy !== null || cell.trim() === ''}>
          Find
        </button>
        <p className="sb-hint sb-hint--tight">Lists every vault bound to the cell, whoever locked it, so the party an outcome pays can release it.</p>
      </section>}
      {asked === undefined && found !== null && found.map(card)}
    </div>
  );
}
