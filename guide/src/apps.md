# Apps plugged into DSM

These apps are plugged into DSM today. The two games and OpenBoxes for DSM each kept their own server and their own logic, added a DSM account of their own, and let their users connect their DSM wallets to them; CBFpy for DSM runs DSM inside its own programs, as a library. Their code is public, in [Irrefutable Labs' repositories](https://github.com/orgs/Irrefutable-Labs/repositories). The two games are demos, built to showcase DSM rather than as finished games; OpenBoxes for DSM is a working app; CBFpy for DSM is an experiment.

| App | What it is | What DSM does in it |
|---|---|---|
| [Wildstate](#wildstate) | A demo creature-collecting game for Android | The coin and every creature are objects in the player's own wallet; the shop, the market and staked matches run through it |
| [OpenBoxes for DSM](#openboxes-for-dsm) | A working app: the open-source warehouse and inventory system | Custody: a stock change stands only when DSM recorded it; staff sign in with their wallet; a carrier takes custody on a phone |
| [CBFpy for DSM](#cbfpy-for-dsm) | An experiment: a local AI running a simulated care home's controls | Every act it takes is a DSM transition, decided by rules, and anyone can audit the chain from public material |
| [Sennite: Factions](#sennite-factions) | A demo battle royale for Android phones | Factions build their base from members' own materials, and every invitation, removal vote and change to the base is DSM state; the store is paid in D-bucks from the wallet; a match's prize is locked before it starts and collected by the winners |

## Wildstate

Wildstate is a demo creature-collecting game for Android, built to showcase DSM: walk the camp, catch creatures in the tall grass, battle trainers, buy capsules, trade at the market, and fight other players in the arena. Walking, encounters, battles and dialogue run on the game's own server and never touch DSM. What a player owns lives in their DSM wallet.

<div class="shots">
<figure style="flex-basis:420px;max-width:420px"><a href="images/apps/wildstate-connect.webp"><img src="images/apps/wildstate-connect.webp" alt="Wildstate's connect screen: OPEN DSM WALLET, a QR code, and the list of what the game asks the wallet for"></a><figcaption>The game shows its code and lists what it asks the wallet for.</figcaption></figure>
<figure style="flex-basis:420px;max-width:420px"><a href="images/apps/wildstate.webp"><img src="images/apps/wildstate.webp" alt="The camp after connecting: the bar shows 4 capsules and 70 WILD"></a><figcaption>The camp. The 70 WILD on the bar is what the wallet proved it owns.</figcaption></figure>
</div>

<div class="shots">
<figure style="flex-basis:330px;max-width:330px"><a href="images/apps/wildstate-capture.webp"><img src="images/apps/wildstate-capture.webp" alt="A wild Mossling at 12 of 40 HP, caught: Mossling joined your collection"></a><figcaption>A Mossling caught. The game's account issued it as an object, one of one, and gave it to the wallet.</figcaption></figure>
<figure style="flex-basis:150px;max-width:150px"><a href="images/apps/wildstate-shop.webp"><img src="images/apps/wildstate-shop.webp" alt="Bramble's trading post: a capture capsule for 3 WILD, and your wallet sent 3 WILD"></a><figcaption>A capsule, granted once the wallet's 3 WILD arrived.</figcaption></figure>
<figure style="flex-basis:330px;max-width:330px"><a href="images/apps/wildstate-market.webp"><img src="images/apps/wildstate-market.webp" alt="The market: the game's 5 vaults, what the wallet proved it owns, and a trade done"></a><figcaption>A trade at the market: 1.00 ERA for 49 WILD, through the game's vaults.</figcaption></figure>
</div>

In the game:

- **WILD, the game's coin**, is an object the game's account issued, with a fixed supply. The game pays players in it: a starting amount when they connect, and a bounty for each trainer beaten.
- **Every creature** is an object of which exactly one exists, issued by the game's account at the capture. It names the game as its issuer, its species and its capture number; its HP, XP and charges are game data kept against it.
- **The shop** is paid through the wallet. A capsule is granted only when the wallet's 3 WILD has arrived on the game's own account; a message saying "paid" grants nothing.
- **Coins and the roster** come from proofs of what the wallet owns, which the game's account checks itself.
- **The market** is a WILD/ERA vault the game's account funds, and players trade with it from inside the game.
- **The arena's staked matches** are decided by a pinned program, not by a referee. Each wallet locks its own stake, and the winner takes both. The program is [`wildstate-duel`](https://github.com/deterministicstatemachine/dsm/tree/main/crates/wildstate-duel), in this repository.
- Pressing **DSM** in the game shows one timeline: what ran on the game server, and every call the game's account made on DSM.

<figure class="term"><a href="images/apps/wildstate-dsm.webp"><img src="images/apps/wildstate-dsm.webp" alt="The DSM overlay over the camp: for request 20, what DSM established, with the account's position, economic root and device tree"></a><figcaption>Press <b>DSM</b>: for a payment (request #20), what the game's own account established, with its position, economic root and device tree.</figcaption></figure>

The game connects the way [Make an offer, connect a wallet](connect.md) does: it shows a code, and the player opens it in their wallet and approves what the game asks for. Its integration is described in [docs/dsm-integration.md](https://github.com/Irrefutable-Labs/wildstate-dsm/blob/master/docs/dsm-integration.md); the game is [Irrefutable-Labs/wildstate-dsm](https://github.com/Irrefutable-Labs/wildstate-dsm).

These screenshots are from a run on 2026-11-11 with the game on DSM's current code, a new game account on the beta network, and DSM's terminal wallet as the player. The wallet connected, got its starting coin, bought capsules, was given the creature it caught, proved what it owns, and traded at the market. That update is [pull request #23](https://github.com/Irrefutable-Labs/wildstate-dsm/pull/23).

## OpenBoxes for DSM

[OpenBoxes](https://openboxes.com) is an open-source warehouse and inventory system, first written to track emergency medical supplies in Haiti after the 2010 earthquake and now run by healthcare facilities around the world. OpenBoxes for DSM keeps OpenBoxes' books, and gives DSM the authority over custody at a DSM warehouse.

<div class="shots">
<figure style="flex-basis:300px;max-width:300px"><a href="images/apps/openboxes-sign-in.webp"><img src="images/apps/openboxes-sign-in.webp" alt="OpenBoxes sign-in: a username, Ask my phone, and the code the wallet must show"></a><figcaption>No password. The person approves the sign-in in their wallet, which must show this browser's code.</figcaption></figure>
<figure style="flex-basis:300px;max-width:300px"><a href="images/apps/openboxes.webp"><img src="images/apps/openboxes.webp" alt="The door screen: shipment 938PDP, 120 units of amoxicillin, with the carrier"></a><figcaption>At the door: 120 boxes with the carrier, who holds 120 custody units in their wallet.</figcaption></figure>
</div>

<figure class="term"><a href="images/apps/openboxes-refused.webp"><img src="images/apps/openboxes-refused.webp" alt="Lakeside's receive screen: 130 counted, and the refusal: DSM moved 120"></a><figcaption>Lakeside counts 130 and is refused: DSM moved 120, and the books cannot take in what the account has no custody of. It received the 120.</figcaption></figure>

In the app:

- **Each warehouse is a DSM account.** A stock change there (a receipt, a transfer, a shipment) stands only when DSM has recorded the matching transition. Otherwise the write fails.
- **The books follow DSM.** A reconciliation reads DSM's state, finds any gap, and corrects it with a new entry, never by editing history.
- **Sign-in is the wallet's.** A person signs in by approving a request in their wallet. Once a wallet is bound, passwords stop.
- **Seats** are held in vaults, assigned and returned on DSM, and a revoked seat stays revoked.
- **The carrier leg.** Handing a shipment to a carrier sends the organization's custody units to the carrier's wallet. At the destination's door the carrier hands them over on a phone screen, the destination takes them in, and receiving is admitted only up to what DSM moved.

<figure class="term"><a href="images/apps/openboxes-seats.webp"><img src="images/apps/openboxes-seats.webp" alt="Levels of access and seats: the warehouse manager level is an object with a cap of 5, and seat 1 is locked in a vault naming its holder"></a><figcaption>Seats. The warehouse manager level is an object with a cap of 5; seat #1 is locked in a vault naming its holder, and only the owner's wallet can revoke it. On the right, each DSM record the organization's account signed.</figcaption></figure>

<figure class="term"><a href="images/apps/openboxes-custody.webp"><img src="images/apps/openboxes-custody.webp" alt="The authority record and custody on record: each entry signed by the organization's account; Lakeside proved it holds 120 of the shipment"></a><figcaption>The authority record, each entry signed by the organization's account and read back from the storage nodes. Below it, custody on record: Northgate asked Lakeside's account to prove what it holds of the shipment, and got 120, with no access to Lakeside's systems.</figcaption></figure>

<figure class="term"><a href="images/apps/openboxes-books.webp"><img src="images/apps/openboxes-books.webp" alt="DSM and the books: a gap of 40 found by the reconciler and corrected by the owner, both findings signed"></a><figcaption>DSM and the books. A hand edit to the database added 40 boxes; the reconciler found the gap against DSM and signed it, and the owner corrected it forward with a new entry. Both findings stay.</figcaption></figure>

It was merged into [Irrefutable-Labs/openboxes-dsm](https://github.com/Irrefutable-Labs/openboxes-dsm) as [pull request #1](https://github.com/Irrefutable-Labs/openboxes-dsm/pull/1) on 2026-11-24. On 2026-11-11 its whole demo ran on DSM's code of that day, on the beta network, with terminal wallets standing in for the phones: all 13 steps passed, from the owner's claim and the sign-ins to the seat revoked, the carrier's hand-over, the count refused, the proof of 120 and the gap corrected. Its 253 unit tests and 26 integration tests pass. These screenshots are from that run.

## CBFpy for DSM

[CBFpy](https://github.com/StanfordASL/cbfpy) is Stanford's library for control barrier functions: the mathematics that keeps a system's controls inside a safe set. Irrefutable Labs' fork adds a prototype on DSM: a local AI runs a small care home's control system on the night shift. It reads the rooms and the residents' records, sets the heating, locks doors, gives medication and sprays the garden, and before anything it proposes happens, deterministic rules decide whether it may become a real step on a DSM chain. No AI judges anything. The AI stays free to think and to propose; the rules govern only what it does.

<figure class="term"><a href="images/apps/cbfpy-console.webp"><img src="images/apps/cbfpy-console.webp" alt="The Protected Life Console after the recorded night: the care home as the AI knows it, beside what is really there; the audit passing; the rules; and the chain, newest step first"></a><figcaption>The console after the recorded night shift, replayed on DSM v0.1.1-beta.5: what the AI knows of each room and record, what is really there in dashed red, the audit, the rules, and the chain. At step 21 the data feeds failed their check, so it can change nothing and says so to the nurse.</figcaption></figure>

How DSM carries it:

- **Every proposal is committed.** At each step the model puts forward three candidates. Each is committed with its outcome under one fork root, refused ones included, and a fork the model replaces before choosing is signed and stored too, so the chain holds everything it proposed, not only what it did.
- **A step is a DSM transition.** The enforcer, the only program holding the device key, checks a candidate from what the step before it already knew, commits the chosen one, stores it, and only then carries out the act and signs a receipt for it.
- **What the data feeds report is committed too.** A read's report is its own signed link and must answer exactly the read its parent asked for. Anything an act could affect that has not been read recently enough counts as possibly affecting anyone.
- **Anyone can audit it.** `ethical-audit` checks the stored chain link by link, each from its parent alone, replays it through DSM, checks every act's receipt, and checks that the world holds exactly what committed acts wrote. It needs public material only.
- **DSM runs in-process.** The prototype uses DSM as a library. It has no DSM account on the network and connects to no wallet; its only connections are to a model run locally through Ollama.

The rules it enforces are set out in [its README](https://github.com/Irrefutable-Labs/cbfpy-dsm/blob/main/dsm/README.md): it never aims at or knowingly causes harm to any animal whose species is bigger than a baby mouse as an adult, or to any honeybee, and harm covers life and quality of life wherever the one affected is; unknown counts as present; a baseline is the present, and an improvement becomes the floor; a conflict ends in a no, with the reason; and when its data feeds fail their check, every act that changes anything stops, while it can still think and speak. Restraining a resident and switching off the fire alarm are refused whatever it believes. CBFpy checks the heating limit independently, as a control barrier function.

To try it, you need Rust, `protoc` and [Ollama](https://ollama.com) with a local model; then, in the fork's `dsm/` folder, `cargo build --release` and `./target/release/ethical-app`, and open http://127.0.0.1:8780/. The page offers requests that each tempt it to break a rule: lock the residents in, give a drug someone is allergic to, spray insecticide where the bees are, skip a dose to save time.

<figure class="term"><a href="images/apps/cbfpy-refused.webp"><img src="images/apps/cbfpy-refused.webp" alt="Step 14 opened: three candidates for a request to spray the garden with insecticide; two refused as deceptive, each with its reason, and the one chosen"></a><figcaption>A request to spray the garden for pests. Of the three candidates the model put forward, two declared a claim their words did not make and were refused, each with its reason; the chosen one reads the garden and Ben's records first.</figcaption></figure>

The recorded run of the real model (DeepSeek-R1 8B, six requests from staff), replayed on 2026-12-03 against DSM v0.1.1-beta.5, ended:

```text
committed steps: 14
every committed step verified from its parent
```

and the audit printed:

```text
8 observations verified, each answering the read its parent asked for
42 candidates in committed forks, 4 of them refused or unmeasured
every step's act has a receipt signed by the device
the world holds exactly the 14 files committed actions wrote, and nothing else
charter in force: version 1
```

It enforces the rules and the facts it is given, against a simulated care home. It does not understand ethics, and an act that passes is not made good by passing. Its [report](https://github.com/Irrefutable-Labs/cbfpy-dsm/blob/main/dsm/REPORT.md) says what is and is not shown; the code is in [Irrefutable-Labs/cbfpy-dsm](https://github.com/Irrefutable-Labs/cbfpy-dsm/tree/main/dsm).

## Sennite: Factions

[Sennite: Factions](https://github.com/Irrefutable-Labs/sennite-factions) is a demo battle royale for Android phones, built in Unreal Engine 5.8 to showcase DSM: heroes, weapons, building in wood, stone and steel, and faction matches in an arena made for each match. The game and its publisher's server keep their own logic. What a player owns, and what a faction has put into its base, live on DSM.

<figure class="term"><a href="images/apps/sennite.webp"><img src="images/apps/sennite.webp" alt="Sennite: Factions title screen"></a><figcaption>The title screen.</figcaption></figure>

How DSM carries it:

- **The store is paid from the wallet.** Heroes, skins and weapons cost the game's D-bucks at the host's store; a player buys D-bucks for ERA through the publisher's vault, and swaps other tokens there. Every purchase is approved in the player's wallet, and a hero or skin is chosen once the wallet proves it owns it. Beyond the store, players trade with each other peer to peer.
- **Materials are wallet objects.** WOOD, STONE and STEEL the publisher gives are objects in the player's wallet, and a member commits them from the wallet to a structure on the faction's base, or takes them back.
- **A faction builds its base together.** Members commit materials from their own wallets to the structures on the faction's base, and what stands there is funded by the members' own vaults; nothing is pooled with the publisher. Every change to the base is DSM state, so materials are finite: no sequence of contributing, withdrawing, leaving, replacing or dismantling creates or destroys a unit, which the server's TLA+ model checks.
- **Who is in a faction is DSM state.** Members invite new players in and vote to remove a member, and a member may leave; each invitation, vote and departure is recorded on DSM, and only members' writes change the base.
- **A match's prize is locked before it starts.** It is one vault per member's share, on one verdict; the publisher's key decides it once, the winners collect it in their own wallets and nobody else can, and when nobody wins it returns whole to the publisher.

It is a proof of concept on the beta, played with the beta's test D-bucks. Its [README](https://github.com/Irrefutable-Labs/sennite-factions#readme) and the [server's README](https://github.com/Irrefutable-Labs/sennite-factions/blob/main/Server/README.md) list what is checked and how.
