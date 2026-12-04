// SPDX-License-Identifier: Apache-2.0
// Escrow terms a connected app carried (DSM Amendment A42) open the wallet's
// own escrow screen filled in with them. The app is an input device: the
// person sees every term, may change any, and what they approve here is what
// is locked, through the app's request and never through escrow.lock on the
// app's own terms. A party the app named that is neither this device nor a
// contact is said to be so, and a label with a character a screen would hide
// is shown as its bytes.

import React from 'react';
import { act, fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import * as pb from '../../../proto/dsm_app_pb';
import EscrowTab from '../sofi/EscrowTab';
import type { EscrowTerms } from '../../../dsm/connect';
import { ContactsContext } from '../../../contexts/ContactsContext';
import { contactsStore } from '../../../stores/contactsStore';
import { getContacts } from '../../../dsm/contacts';
import { mapContactList } from '../../../domain/mappers';
import { deviceFingerprint } from '../../../domain/displayName';
import { decodeBase32Crockford, encodeBase32Crockford } from '../../../utils/textId';
import { installScriptedPhone, removeScriptedPhone, settle } from '../../../tests/helpers/scriptedPhone';

/** ERA's policy commit, the anchor the wallet's balances carry for it. */
const ERA = 'NNG176RZ6ACTWCDPRNYHXZK2DCZ72SPA9Q6XWGRGQ9JGKZYTESG0';
const utf8 = new TextEncoder();
/** A right-to-left override: it reorders what follows it on screen. */
const RLO = '‮';

function id(fill: number): Uint8Array<ArrayBuffer> {
  return new Uint8Array(32).fill(fill);
}

function listed(alias: string, deviceId: Uint8Array<ArrayBuffer>): pb.ContactAddResponse {
  return new pb.ContactAddResponse({
    alias,
    deviceId,
    genesisHash: new pb.Hash32({ v: id(0x20) }),
    signingPublicKey: new Uint8Array(64).fill(0x30),
    pairing: pb.ContactPairingPhase.IDLE,
    relationshipState: pb.RelationshipState.ESTABLISHED,
  });
}

afterEach(removeScriptedPhone);

describe('escrow terms a connected app carried (A42)', () => {
  it('opens filled in, shows every party, and approves only the terms the person approved', async () => {
    const me = id(0x11);
    const alice = id(0x41);
    const stranger = id(0x77);
    const fp = deviceFingerprint;
    const reached: string[] = [];
    installScriptedPhone({
      'escrow.party': () => {
        reached.push('escrow.party');
        return { case: 'escrowPartyResponse', value: new pb.EscrowPartyResponse({ genesis: id(0x12), deviceId: me }) };
      },
      'escrow.vaults': () => {
        reached.push('escrow.vaults');
        return { case: 'escrowVaultsResponse', value: new pb.EscrowVaultsResponse({}) };
      },
      'contacts.list': {
        case: 'contactsListResponse',
        value: new pb.ContactsListResponse({ contacts: [listed('alice', alice)] }),
      },
    });
    const contacts = mapContactList((await getContacts()).contacts);
    const value = {
      ...contactsStore.getSnapshot(),
      contacts,
      refreshContacts: contactsStore.refreshContacts,
      addContact: contactsStore.addContact,
      unpairContact: contactsStore.unpair,
      terminateContact: async () => { throw new Error('terminateContact is not reached by this test'); },
      setError: contactsStore.setError,
    };
    const hiddenLabel = utf8.encode(`${RLO}refund`);
    const sent: EscrowTerms = {
      external: utf8.encode('order 1042: 3 crates'),
      token: decodeBase32Crockford(ERA),
      amountEntered: '5',
      outcomes: [
        { outcome: utf8.encode('delivered'), decidedBy: [me, alice], pays: alice },
        { outcome: hiddenLabel, decidedBy: [stranger], pays: me },
      ],
    };
    const approved: EscrowTerms[] = [];
    const onApprove = async (terms: EscrowTerms) => {
      approved.push(terms);
      return 'Index: locked.';
    };
    const onDecline = async () => 'declined';

    await act(async () => {
      render(
        <ContactsContext.Provider value={value}>
          <EscrowTab
            tokenOptions={[{ value: ERA, ticker: 'ERA' }]}
            onMoved={async () => undefined}
            asked={{ appName: 'Index', terms: sent, onApprove, onDecline }}
          />
        </ContactsContext.Provider>,
      );
      await settle();
    });

    // Only the lock form is shown, filled in with what the app sent.
    expect(screen.getByText(/sent these escrow terms, as they were typed into it/)).toBeInTheDocument();
    expect(screen.queryByText('Your escrow vaults')).not.toBeInTheDocument();
    expect(screen.getByLabelText('Stake')).toHaveValue('5');
    expect(screen.getByLabelText('Agreement, exactly as every party has it')).toHaveValue('order 1042: 3 crates');
    expect(screen.getByLabelText('Outcome 1')).toHaveValue('delivered');
    // A label holding a character a screen would hide is shown as its bytes.
    expect(screen.getByLabelText('Outcome 2')).toHaveValue(encodeBase32Crockford(hiddenLabel));
    expect(screen.getByLabelText(`Outcome 1 decided by This device, device ${fp(me)}`)).toBeChecked();
    expect(screen.getByLabelText(`Outcome 1 decided by alice, device ${fp(alice)}`)).toBeChecked();
    // A party the app named that the wallet does not know is shown, and said to be so.
    expect(screen.getByLabelText(`Outcome 2 decided by Not one of your contacts, device ${fp(stranger)}`)).toBeChecked();
    expect(screen.getByText(new RegExp(`Device ${fp(stranger)} is not one of your contacts`))).toBeInTheDocument();

    // The person changes the amount, and takes the stranger off outcome 2 for this device.
    fireEvent.change(screen.getByLabelText('Stake'), { target: { value: '7' } });
    fireEvent.click(screen.getByLabelText(`Outcome 2 decided by Not one of your contacts, device ${fp(stranger)}`));
    fireEvent.click(screen.getByLabelText(`Outcome 2 decided by This device, device ${fp(me)}`));

    // The review says what was changed from what the app sent.
    fireEvent.click(screen.getByRole('button', { name: 'Lock stake' }));
    const review = screen.getByText(/^Lock 7 ERA in an escrow vault\?/);
    expect(review).toHaveTextContent('You changed the amount, the outcomes from what Index sent.');
    expect(approved).toHaveLength(0);
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Confirm' }));
      await settle();
    });

    // What is approved is the form's terms: the change, and the app's bytes where unchanged.
    expect(approved).toHaveLength(1);
    const [mine] = approved;
    expect(mine.amountEntered).toBe('7');
    expect(Array.from(mine.external)).toEqual(Array.from(sent.external));
    expect(Array.from(mine.token)).toEqual(Array.from(sent.token));
    expect(Array.from(mine.outcomes[1].outcome)).toEqual(Array.from(hiddenLabel));
    expect(mine.outcomes[1].decidedBy.map((d) => encodeBase32Crockford(d))).toEqual([encodeBase32Crockford(me)]);
    expect(screen.getByText('Index: locked.')).toBeInTheDocument();
    // Nothing went to escrow.lock from the screen: the approval carries the
    // terms. The vaults are read again once the stake moved.
    expect(reached).toEqual(['escrow.party', 'escrow.vaults', 'escrow.vaults']);
  });
});

