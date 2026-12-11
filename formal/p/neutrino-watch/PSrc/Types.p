// Shared types and events. See README.md for the mapping to code.

// Version selects which wallet / client behavior is modeled.
//   V0181: old wallet (wallet/wallet.go syncWithChain -> rescanWithTarget ->
//          chain/neutrino.go Rescan with WatchInputs for OutputsToWatch).
//   V0190: master syncer; WatchOutputs -> NeutrinoClient.NotifySpent no-op.
//   VFIX:  neutrino-spend-watch worktree; WatchOutputs -> watchOutputSpends
//          -> notifyRescan(nil, inputs) -> Update(AddInputs) or WatchInputs.
enum Version { V0181, V0190, VFIX }

// An output: op is an abstract outpoint id; wallet is true when it pays the
// wallet's single watched script W (an address the Store holds).
type Out = (op: int, wallet: bool);

// A transaction spends abstract outpoints and creates outputs.
type Tx = (id: int, spends: seq[int], outs: seq[Out]);

// A block. hash is unique per block; prev is the parent's hash.
type Block = (height: int, hash: int, prev: int, txs: seq[Tx]);

// A subscription event as delivered by NeutrinoClient onFilteredBlockConnected
// / onBlockDisconnected -> chainEventStream.publish. kind 0 = connected (with
// the rescan's RelevantTxs), kind 1 = disconnected.
type SubEv = (gen: int, kind: int, blk: Block, relevant: seq[Tx]);

type Stamp = (h: int, hash: int);

// Request to the client's notification rescan (chain/neutrino.go
// notifyRescan in the fix, NotifyReceived in master, Rescan in v0.18.1).
//   replace: v0.18.1 Rescan(startHash, addrs, inputs) which replaces any
//            active rescan and starts at the wallet's synced block.
type NotifyReq = (addrs: bool, inputs: set[int], replace: bool, startH: int,
                  startHash: int);

// The wallet's confirmed view: confirmed credits paying W, and for each, the
// confirmed spender recorded (if any).
type View = (credits: set[int], spent: map[int, int]);

type WStatus = (idle: bool, h: int, hash: int, view: View, version: Version);
type CSStatus = (quiet: bool, tipH: int, tipHash: int);

// mutation (sensitivity checks only, 0 = faithful model):
//   1: ensureSyncedAtTip reports synced right after openSubscription (no
//      final tip recheck after watch installation).
//   2: putSyncBatch does not call refreshLiveWatches after committing
//      catch-up results with an open subscription.
//   3: candidate remedy on top of the fix: after any rewind while a
//      subscription is open, call refreshLiveWatches again.
type WalletCfg = (cs: machine, version: Version, threshold: int,
                  preUnminedSweep: bool, preSpent: bool,
                  mutation: int);

type TestCfg = (version: Version, scenario: int, threshold: int,
                mutation: int);

// Driver -> ChainService.
event eMine: seq[Tx];
event eReorg: seq[Tx];
event eQueryCS: machine;
event eCSStatus: CSStatus;

// Wallet -> ChainService requests and their replies.
event eSetWallet: machine;
event eGetBest;
event eBest: Stamp;
event eGetBlocks: (lo: int, hi: int);
event eBlocks: seq[Block];
event eGetMain;
event eMain: seq[Block];
event eSubscribe: int;
event eSubscribed;
event eUnsubscribe;
event eNotifyRescan: NotifyReq;
event eNotifyDone;

// ChainService -> Wallet subscription delivery.
event eSubEvent: SubEv;

// ChainService self event: one rescan actor step.
event eRescanStep;

// Wallet self event: one runSyncStep.
event eStep;

// Driver -> Wallet.
event eWalletPublish: (d: machine, tx: Tx);
event ePublished;
event eQueryWallet: machine;
event eWalletStatus: WStatus;

event eTick;

// Spec observations.
event eMainChain: seq[Block];
event eFinal: WStatus;
