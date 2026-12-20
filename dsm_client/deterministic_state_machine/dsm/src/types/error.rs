// SPDX-License-Identifier: MIT OR Apache-2.0

//! Comprehensive error types for DSM protocol operations.
//!
//! The primary error type is [`DsmError`], which covers all failure modes across
//! the protocol stack: cryptographic failures, state machine violations, storage
//! errors, network issues, and protocol-level rejections.
//!
//! [`DeterministicSafetyClass`] categorizes Tripwire fork-exclusion rejections
//! that are deterministic and canonical across all participants.

use std::{error::Error, fmt::Display};
use super::crypto_error::CryptoError;

/// Deterministic safety classification for Tripwire fork-exclusion rejections.
///
/// These classifications are stable and canonical — all honest participants
/// will arrive at the same classification for a given state transition attempt.
/// They represent protocol-level rejections that prevent fork attacks.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum DeterministicSafetyClass {
    /// The parent state has already been consumed by another successor.
    /// This is the core Tripwire invariant: no two valid successors from the same tip.
    ParentConsumed,
    /// A precommitment has become stale (superseded by a newer chain tip).
    StalePrecommit,
    /// The expected chain tip does not match the actual current tip.
    TipMismatch,
}

impl DeterministicSafetyClass {
    pub const fn as_str(&self) -> &'static str {
        match self {
            DeterministicSafetyClass::ParentConsumed => "ParentConsumed",
            DeterministicSafetyClass::StalePrecommit => "StalePrecommit",
            DeterministicSafetyClass::TipMismatch => "TipMismatch",
        }
    }
}

/// Specific error types for Bitcoin operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BitcoinErrorType {
    /// Invalid Bitcoin address format.
    InvalidAddress,
    /// Insufficient Bitcoin balance for operation.
    InsufficientBalance,
    /// Bitcoin transaction failed to broadcast.
    BroadcastFailure,
    /// Bitcoin transaction confirmation timeout.
    ConfirmationTimeout,
    /// Invalid transaction format or structure.
    InvalidTransaction,
    /// Bitcoin network connection error.
    NetworkError,
    /// Bitcoin script validation failure.
    ScriptValidationError,
    /// Fee estimation failure.
    FeeEstimationError,
    /// UTXO selection failure.
    UtxoSelectionError,
    /// Transaction size exceeds limits.
    TransactionTooLarge,
    /// Invalid signature on Bitcoin transaction.
    InvalidSignature,
    /// Bitcoin block not found.
    BlockNotFound,
    /// Transaction not found in blockchain.
    TransactionNotFound,
    /// Insufficient confirmations for operation.
    InsufficientConfirmations,
    /// Bitcoin amount is below dust threshold.
    DustAmount,
    /// Invalid Bitcoin network (mainnet/testnet mismatch).
    InvalidNetwork,
}

/// Specific error types for HTLC operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HtlcErrorType {
    /// HTLC hash lock mismatch.
    HashLockMismatch,
    /// HTLC timelock expired.
    TimelockExpired,
    /// HTLC preimage invalid.
    InvalidPreimage,
    /// HTLC script construction failure.
    ScriptConstructionError,
    /// HTLC refund condition not met.
    RefundConditionNotMet,
    /// HTLC claim condition not met.
    ClaimConditionNotMet,
    /// HTLC already claimed.
    AlreadyClaimed,
    /// HTLC already refunded.
    AlreadyRefunded,
    /// HTLC amount mismatch.
    AmountMismatch,
}

impl BitcoinErrorType {
    pub const fn as_str(&self) -> &'static str {
        match self {
            BitcoinErrorType::InvalidAddress => "InvalidAddress",
            BitcoinErrorType::InsufficientBalance => "InsufficientBalance",
            BitcoinErrorType::BroadcastFailure => "BroadcastFailure",
            BitcoinErrorType::ConfirmationTimeout => "ConfirmationTimeout",
            BitcoinErrorType::InvalidTransaction => "InvalidTransaction",
            BitcoinErrorType::NetworkError => "NetworkError",
            BitcoinErrorType::ScriptValidationError => "ScriptValidationError",
            BitcoinErrorType::FeeEstimationError => "FeeEstimationError",
            BitcoinErrorType::UtxoSelectionError => "UtxoSelectionError",
            BitcoinErrorType::TransactionTooLarge => "TransactionTooLarge",
            BitcoinErrorType::InvalidSignature => "InvalidSignature",
            BitcoinErrorType::BlockNotFound => "BlockNotFound",
            BitcoinErrorType::TransactionNotFound => "TransactionNotFound",
            BitcoinErrorType::InsufficientConfirmations => "InsufficientConfirmations",
            BitcoinErrorType::DustAmount => "DustAmount",
            BitcoinErrorType::InvalidNetwork => "InvalidNetwork",
        }
    }
}

impl HtlcErrorType {
    pub const fn as_str(&self) -> &'static str {
        match self {
            HtlcErrorType::HashLockMismatch => "HashLockMismatch",
            HtlcErrorType::TimelockExpired => "TimelockExpired",
            HtlcErrorType::InvalidPreimage => "InvalidPreimage",
            HtlcErrorType::ScriptConstructionError => "ScriptConstructionError",
            HtlcErrorType::RefundConditionNotMet => "RefundConditionNotMet",
            HtlcErrorType::ClaimConditionNotMet => "ClaimConditionNotMet",
            HtlcErrorType::AlreadyClaimed => "AlreadyClaimed",
            HtlcErrorType::AlreadyRefunded => "AlreadyRefunded",
            HtlcErrorType::AmountMismatch => "AmountMismatch",
        }
    }
}

/// Comprehensive error type for DSM operations
#[derive(Debug)]
pub enum DsmError {
    /// Deterministic safety rejection (Tripwire): parent already consumed or stale precommit.
    DeterministicSafety {
        classification: DeterministicSafetyClass,
        message: String,
    },
    /// Protobuf serialization or deserialization failure.
    Serialization {
        /// What operation was being performed.
        context: String,
        /// Underlying serialization error, if any.
        source: Option<Box<dyn Error + Send + Sync>>,
        /// The entity type being serialized (e.g., "Envelope", "State").
        entity: String,
        /// Additional diagnostic details.
        details: Option<String>,
    },
    /// Internal logic error that should not occur under normal operation.
    Internal {
        /// Description of the internal failure.
        context: String,
        /// Underlying cause, if available.
        source: Option<String>,
    },
    /// BLE (Bluetooth Low Energy) transport error.
    Bluetooth(String),
    /// The current state is invalid for the requested operation.
    InvalidState(String),
    /// A function argument failed validation.
    InvalidArgument(String),
    /// The entity being created already exists (e.g., duplicate contact, token).
    AlreadyExists(String),
    /// Standard I/O error wrapper.
    Io(std::io::Error),
    /// Uncategorized error with a descriptive message.
    Other(String),
    /// Failed to acquire a mutex or RwLock (poisoned or contended).
    LockError,
    /// Generic error with optional chained source.
    Generic {
        /// Error description.
        message: String,
        /// Underlying cause, if any.
        source: Option<Box<dyn Error + Send + Sync>>,
    },
    /// Persistent storage read/write failure.
    Storage {
        /// Description of the storage operation that failed.
        context: String,
        /// Underlying storage error, if any.
        source: Option<Box<dyn Error + Send + Sync>>,
    },
    /// Network communication failure (storage node, relay).
    Network {
        /// Description of the network operation that failed.
        context: String,
        /// Underlying network error, if any.
        source: Option<Box<dyn Error + Send + Sync>>,
        /// The network entity involved (e.g., storage node ID).
        entity: String,
        /// Additional diagnostic details.
        details: Option<String>,
    },
    /// State machine transition or validation failure.
    StateMachine(String),
    /// A required entity was not found in storage or state.
    NotFound {
        /// Type of entity that was not found (e.g., "Token", "Contact").
        entity: String,
        /// Additional lookup details (e.g., the ID searched for).
        details: Option<String>,
        /// Context of the lookup operation.
        context: String,
        /// Underlying cause, if any.
        source: Option<Box<dyn Error + Send + Sync>>,
    },
    /// Input validation failure (malformed data, constraint violation).
    Validation {
        /// Description of what validation failed.
        context: String,
        /// Underlying cause, if available.
        source: Option<String>,
    },
    /// Security policy violation (unauthorized access, tampered data).
    Security {
        /// Description of the security violation.
        context: String,
        /// Detailed explanation of the violation.
        details: String,
    },
    /// Chain height divergence detected between local and remote state.
    ClockDrift {
        /// Description of the drift condition.
        message: String,
        /// Local hash chain height.
        local_height: u64,
        /// Remote hash chain height.
        remote_height: u64,
    },
    /// A function parameter is out of range or malformed.
    InvalidParameter(String),
    /// Cryptographic or state verification failure.
    Verification(String),
    /// State construction or access error.
    State(String),
    /// Sparse Merkle Tree proof generation or verification failure.
    Merkle(String),
    /// Bilateral relationship management error.
    Relationship(String),
    /// dBTC tap safety violation (policy-enforced, §12).
    /// These are hard rejections — the operation cannot proceed because it
    /// would create an unredeemable vault or violate a protocol invariant.
    BitcoinTapSafety {
        /// Which safety invariant was violated (e.g., "dust_floor", "successor_depth",
        /// "timeout_ordering", "vault_floor").
        invariant: String,
        /// Human-readable explanation.
        message: String,
    },
    /// Configuration loading or validation error.
    Configuration {
        /// Description of the configuration issue.
        context: String,
        /// Underlying cause, if any.
        source: Option<Box<dyn Error + Send + Sync>>,
    },
    /// Token balance is too low for the requested transfer.
    InsufficientBalance {
        /// The token type that has insufficient balance.
        token_id: String,
        /// Current available balance.
        available: u64,
        /// Amount that was requested.
        requested: u64,
    },
    /// The requested operation is not valid in the current context.
    InvalidOperation(String),
    /// A transition whose operation does nothing (MR-DSM-0201): a zero-effect
    /// transition is not a transition, so Core advances no relationship by it.
    ZeroEffectTransition,
    /// A token policy (CPTA) was violated during a state transition.
    PolicyViolation {
        /// The token whose policy was violated.
        token_id: String,
        /// Description of the policy violation.
        message: String,
        /// Underlying cause, if any.
        source: Option<Box<dyn Error + Send + Sync>>,
    },
    /// The caller lacks authorization for the requested operation.
    Unauthorized {
        /// Description of the unauthorized action.
        context: String,
        /// Underlying cause, if any.
        source: Option<Box<dyn Error + Send + Sync>>,
    },
    /// Timing-related error (used only for non-authoritative operational purposes).
    TimeError(String),
    /// A required feature is not available (not compiled in or not supported).
    FeatureNotAvailable {
        /// Name of the unavailable feature.
        feature: String,
        /// Additional context about why it is unavailable.
        context: Option<String>,
    },
    /// Data integrity check failure (hash mismatch, corrupted data).
    Integrity {
        /// Description of the integrity violation.
        context: String,
        /// Underlying cause, if any.
        source: Option<Box<dyn Error + Send + Sync>>,
    },
    /// A contact was not found in the contact manager.
    ContactNotFound(String),
    /// A bilateral relationship was not found.
    RelationshipNotFound(String),
    /// Contact data is malformed or fails validation.
    InvalidContact(String),
    /// A pending request (pairing, transfer) was not found.
    RequestNotFound(String),
    /// Legacy serialization error (prefer [`DsmError::Serialization`] for new code).
    SerializationError(String),
    /// SPHINCS+ signature verification failed.
    InvalidSignature,
    /// The requested functionality has not been implemented.
    NotImplemented(String),
    /// SPHINCS+ or ML-KEM public key is malformed or the wrong length.
    InvalidPublicKey,
    /// SPHINCS+ secret key is malformed or the wrong length.
    InvalidSecretKey,
    /// A cryptographic key has an incorrect length.
    InvalidKeyLength,
    /// ML-KEM ciphertext decapsulation failed.
    InvalidCiphertext,
    /// An index is out of bounds for the target collection.
    InvalidIndex,
    /// A token reference is invalid or points to a non-existent token.
    InvalidToken {
        /// The token ID that is invalid.
        token_id: String,
        /// Additional context about why it is invalid.
        context: Option<String>,
    },
    /// Cryptographic primitive error (BLAKE3, SPHINCS+, ML-KEM, salted-BLAKE3 commitments).
    Crypto(CryptoError),
    /// OS-level system error (file permissions, resource limits).
    SystemError(String),
    /// The faucet has been administratively disabled.
    FaucetDisabled,
    /// The faucet is not available on this network (e.g., mainnet).
    FaucetNotAvailable,
    /// Inbox token is invalid and cannot be re-registered (genesis-bound).
    InboxTokenInvalid(String),
    /// Bitcoin-specific errors for deposits, withdrawals, and HTLC operations.
    BitcoinDeposit {
        /// Description of the deposit operation that failed.
        context: String,
        /// The specific Bitcoin error type.
        error_type: BitcoinErrorType,
        /// Underlying cause, if any.
        source: Option<Box<dyn Error + Send + Sync>>,
    },
    /// Bitcoin withdrawal operation errors.
    BitcoinWithdrawal {
        /// Description of the withdrawal operation that failed.
        context: String,
        /// The specific Bitcoin error type.
        error_type: BitcoinErrorType,
        /// Underlying cause, if any.
        source: Option<Box<dyn Error + Send + Sync>>,
    },
    /// HTLC (Hash Time Locked Contract) operation errors.
    HtlcError {
        /// Description of the HTLC operation that failed.
        context: String,
        /// The specific HTLC error type.
        error_type: HtlcErrorType,
        /// Underlying cause, if any.
        source: Option<Box<dyn Error + Send + Sync>>,
    },
}

impl DsmError {
    /// Creates a new crypto error
    ///
    /// # Arguments
    /// * `context` - Descriptive context for the error
    /// * `source` - Optional source error that caused this error
    pub fn crypto<E>(context: impl Into<String>, source: Option<E>) -> Self
    where
        E: std::fmt::Display,
    {
        DsmError::Crypto(CryptoError {
            context: context.into(),
            operation: "crypto_op".to_string(),
            source: source.map(|e| e.to_string()),
        })
    }

    /// Creates a new storage error
    pub fn storage<E>(context: impl Into<String>, source: Option<E>) -> Self
    where
        E: Error + Send + Sync + 'static,
    {
        DsmError::Storage {
            context: context.into(),
            source: source.map(|e| Box::new(e) as Box<dyn Error + Send + Sync>),
        }
    }

    /// Creates a new network error
    ///
    /// # Arguments
    /// * `context` - Descriptive context for the error
    /// * `source` - Optional source error that caused this error
    pub fn network<E>(context: impl Into<String>, source: Option<E>) -> Self
    where
        E: Error + Send + Sync + 'static,
    {
        DsmError::Network {
            context: context.into(),
            source: source.map(|e| Box::new(e) as Box<dyn Error + Send + Sync>),
            entity: String::new(),
            details: None,
        }
    }

    /// Creates a new state machine error
    ///
    /// # Arguments
    /// * `message` - Error message
    pub fn state_machine(message: impl Into<String>) -> Self {
        DsmError::StateMachine(message.into())
    }

    /// Creates a new "not found" error
    ///
    /// # Arguments
    pub fn not_found(entity: impl Into<String>, details: Option<impl Into<String>>) -> Self {
        DsmError::NotFound {
            entity: entity.into(),
            details: details.map(|d| d.into()),
            context: String::from("Entity not found"),
            source: None,
        }
    }

    /// Creates a new internal error
    ///
    /// # Arguments
    /// * `context` - Descriptive context for the error
    /// * `source` - Optional source error that caused this error
    pub fn internal<E>(context: impl Into<String>, source: Option<E>) -> Self
    where
        E: std::fmt::Display,
    {
        DsmError::Internal {
            context: context.into(),
            source: source.map(|e| e.to_string()),
        }
    }

    /// Creates a new invalid-parameter error
    ///
    /// # Arguments
    /// * `message` - Description of the invalid parameter
    pub fn invalid_parameter(message: impl Into<String>) -> Self {
        DsmError::InvalidParameter(message.into())
    }

    /// Creates a new verification error
    ///
    /// # Arguments
    /// * `message` - Description of the verification error
    pub fn verification(message: impl Into<String>) -> Self {
        DsmError::Verification(message.into())
    }

    /// Creates a new state error
    ///
    /// # Arguments
    /// * `message` - Description of the state error
    pub fn state(message: impl Into<String>) -> Self {
        DsmError::State(message.into())
    }

    /// Creates a new Merkle tree error
    ///
    /// # Arguments
    /// * `message` - Description of the Merkle error
    pub fn merkle(message: impl Into<String>) -> Self {
        DsmError::Merkle(message.into())
    }

    /// Creates a new relationship error
    ///
    /// # Arguments
    /// * `message` - Description of the relationship error
    pub fn relationship(message: impl Into<String>) -> Self {
        DsmError::Relationship(message.into())
    }

    /// Creates a new parsing error
    ///
    /// # Arguments
    /// * `context` - Descriptive context for the error
    /// * `source` - Optional source error that caused this error
    pub fn parsing<E>(context: impl Into<String>, source: Option<E>) -> Self
    where
        E: Error + Send + Sync + 'static,
    {
        DsmError::Validation {
            context: format!("Parsing error: {}", context.into()),
            source: source.map(|e| e.to_string()),
        }
    }

    /// Creates a new generic error
    ///
    /// # Arguments
    /// * `message` - Error message
    /// * `source` - Optional source error that caused this error
    pub fn generic<E>(message: impl Into<String>, source: Option<E>) -> Self
    where
        E: Error + Send + Sync + 'static,
    {
        DsmError::Generic {
            message: message.into(),
            source: source.map(|e| Box::new(e) as Box<dyn Error + Send + Sync>),
        }
    }

    /// Creates a new lock error
    pub fn lock_error() -> Self {
        DsmError::LockError
    }

    /// Creates a new serialization error
    ///
    /// # Arguments
    /// * `context` - Descriptive context for the error
    /// * `entity` - Entity being serialized
    /// * `details` - Optional additional details
    /// * `source` - Optional source error
    pub fn serialization_error<E>(
        context: impl Into<String>,
        entity: impl Into<String>,
        details: Option<impl Into<String>>,
        source: Option<E>,
    ) -> Self
    where
        E: Error + Send + Sync + 'static,
    {
        DsmError::Serialization {
            context: context.into(),
            source: source.map(|e| Box::new(e) as Box<dyn Error + Send + Sync>),
            entity: entity.into(),
            details: details.map(|d| d.into()),
        }
    }

    /// Creates a new invalid operation error
    ///
    /// # Arguments
    /// * `message` - Description of the invalid operation
    pub fn invalid_operation(message: impl Into<String>) -> Self {
        DsmError::InvalidOperation(message.into())
    }

    /// Creates a deterministic safety rejection (Tripwire / stale precommit)
    pub fn deterministic_safety(
        classification: DeterministicSafetyClass,
        message: impl Into<String>,
    ) -> Self {
        DsmError::DeterministicSafety {
            classification,
            message: message.into(),
        }
    }

    /// Creates a new policy violation error
    ///
    /// # Arguments
    /// * `token_id` - Token ID that has the policy violation
    /// * `message` - Description of the policy violation
    /// * `source` - Optional source error that caused this error
    pub fn policy_violation<E>(
        token_id: impl Into<String>,
        message: impl Into<String>,
        source: Option<E>,
    ) -> Self
    where
        E: Error + Send + Sync + 'static,
    {
        DsmError::PolicyViolation {
            token_id: token_id.into(),
            message: message.into(),
            source: source.map(|e| Box::new(e) as Box<dyn Error + Send + Sync>),
        }
    }

    /// Creates a new unauthorized error
    ///
    /// # Arguments
    /// * `context` - Description of what was unauthorized
    /// * `source` - Optional source error
    pub fn unauthorized<E>(context: impl Into<String>, source: Option<E>) -> Self
    where
        E: Error + Send + Sync + 'static,
    {
        DsmError::Unauthorized {
            context: context.into(),
            source: source.map(|e| Box::new(e) as Box<dyn Error + Send + Sync>),
        }
    }

    /// Creates a new Bitcoin deposit error
    ///
    /// # Arguments
    /// * `context` - Descriptive context for the deposit error
    /// * `error_type` - Specific type of Bitcoin error
    /// * `source` - Optional source error that caused this error
    pub fn bitcoin_deposit<E>(
        context: impl Into<String>,
        error_type: BitcoinErrorType,
        source: Option<E>,
    ) -> Self
    where
        E: Error + Send + Sync + 'static,
    {
        DsmError::BitcoinDeposit {
            context: context.into(),
            error_type,
            source: source.map(|e| Box::new(e) as Box<dyn Error + Send + Sync>),
        }
    }

    /// Creates a new Bitcoin withdrawal error
    ///
    /// # Arguments
    /// * `context` - Descriptive context for the withdrawal error
    /// * `error_type` - Specific type of Bitcoin error
    /// * `source` - Optional source error that caused this error
    pub fn bitcoin_withdrawal<E>(
        context: impl Into<String>,
        error_type: BitcoinErrorType,
        source: Option<E>,
    ) -> Self
    where
        E: Error + Send + Sync + 'static,
    {
        DsmError::BitcoinWithdrawal {
            context: context.into(),
            error_type,
            source: source.map(|e| Box::new(e) as Box<dyn Error + Send + Sync>),
        }
    }

    /// Creates a new HTLC error
    ///
    /// # Arguments
    /// * `context` - Descriptive context for the HTLC error
    /// * `error_type` - Specific type of HTLC error
    /// * `source` - Optional source error that caused this error
    pub fn htlc_error<E>(
        context: impl Into<String>,
        error_type: HtlcErrorType,
        source: Option<E>,
    ) -> Self
    where
        E: Error + Send + Sync + 'static,
    {
        DsmError::HtlcError {
            context: context.into(),
            error_type,
            source: source.map(|e| Box::new(e) as Box<dyn Error + Send + Sync>),
        }
    }

    /// Determines if an error represents a recoverable condition
    ///
    /// # Returns
    /// * `true` if the error might be recoverable with retry
    /// * `false` if the error represents a permanent failure
    pub fn is_recoverable(&self) -> bool {
        match self {
            DsmError::Serialization { .. } => false,
            DsmError::State(_) => false,
            DsmError::Generic { .. } => false,
            DsmError::Bluetooth(_) => false,
            DsmError::InvalidOperation(_) => false,
            DsmError::DeterministicSafety { .. } => false,
            // ...existing arms...
            DsmError::Network { .. } => true,
            DsmError::Storage { .. } => true,
            DsmError::LockError => true,
            _ => false,
        }
    }
}

impl Display for DsmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DsmError::Serialization {
                context,
                source,
                entity,
                details,
            } => {
                write!(f, "Serialization error [{entity}]: {context}")?;
                if let Some(d) = details {
                    write!(f, " - details: {d}")?;
                }
                if let Some(s) = source {
                    write!(f, " - caused by: {s}")?;
                }
                Ok(())
            }
            DsmError::DeterministicSafety {
                classification,
                message,
            } => write!(
                f,
                "Deterministic safety rejection [{}]: {message}",
                classification.as_str()
            ),
            DsmError::InboxTokenInvalid(msg) => write!(f, "Inbox token invalid: {msg}"),
            DsmError::Internal { context, source } => {
                write!(f, "Internal error: {context}")?;
                if let Some(s) = source {
                    write!(f, " - caused by: {s}")?;
                }
                Ok(())
            }
            DsmError::Bluetooth(msg) => write!(f, "Bluetooth error: {msg}"),
            DsmError::InvalidState(msg) => write!(f, "Invalid state: {msg}"),
            DsmError::InvalidArgument(msg) => write!(f, "Invalid argument: {msg}"),
            DsmError::AlreadyExists(msg) => write!(f, "Already exists: {msg}"),
            DsmError::Io(err) => write!(f, "I/O error: {err}"),
            DsmError::Other(msg) => write!(f, "Other error: {msg}"),
            DsmError::LockError => write!(f, "Failed to acquire lock"),
            DsmError::Generic { message, source } => {
                write!(f, "Generic error: {message}")?;
                if let Some(s) = source {
                    write!(f, " - caused by: {s}")?;
                }
                Ok(())
            }
            DsmError::Storage { context, source } => {
                write!(f, "Storage error: {context}")?;
                if let Some(s) = source {
                    write!(f, " - caused by: {s}")?;
                }
                Ok(())
            }
            DsmError::Network {
                context,
                source,
                entity: _,
                details: _,
            } => {
                write!(f, "Network error: {context}")?;
                if let Some(s) = source {
                    write!(f, " - caused by: {s}")?;
                }
                Ok(())
            }
            DsmError::StateMachine(msg) => write!(f, "State machine error: {msg}"),
            DsmError::NotFound {
                entity,
                details,
                context,
                source: _,
            } => {
                write!(f, "{entity} not found")?;
                if let Some(d) = details {
                    write!(f, ": {d}")?;
                }
                write!(f, " ({context})")?;
                Ok(())
            }
            DsmError::Validation { context, source } => {
                write!(f, "Validation error: {context}")?;
                if let Some(s) = source {
                    write!(f, " - caused by: {s}")?;
                }
                Ok(())
            }
            DsmError::Security { context, details } => {
                write!(f, "Security error: {context} - {details}")
            }
            DsmError::InvalidParameter(msg) => write!(f, "Invalid parameter: {msg}"),
            DsmError::Verification(msg) => write!(f, "Verification error: {msg}"),
            DsmError::State(msg) => write!(f, "State error: {msg}"),
            DsmError::Merkle(msg) => write!(f, "Merkle tree error: {msg}"),
            DsmError::Relationship(msg) => write!(f, "Relationship error: {msg}"),
            DsmError::BitcoinTapSafety { invariant, message } => {
                write!(f, "Bitcoin tap safety violation [{invariant}]: {message}")
            }
            DsmError::Configuration { context, source } => {
                write!(f, "Configuration error: {context}")?;
                if let Some(s) = source {
                    write!(f, " - caused by: {s}")?;
                }
                Ok(())
            }
            DsmError::InsufficientBalance {
                token_id,
                available,
                requested,
            } => {
                write!(
                    f,
                    "Insufficient balance for token {token_id}: available {available}, requested {requested}"
                )
            }
            DsmError::InvalidOperation(msg) => write!(f, "Invalid operation: {msg}"),
            DsmError::ZeroEffectTransition => write!(
                f,
                "Zero-effect transition: an operation that does nothing is no transition \
                 (MR-DSM-0201)"
            ),
            DsmError::PolicyViolation {
                token_id,
                message,
                source,
            } => {
                write!(f, "Token policy violation for {token_id}: {message}")?;
                if let Some(s) = source {
                    write!(f, " - caused by: {s}")?;
                }
                Ok(())
            }
            DsmError::Unauthorized { context, source } => {
                write!(f, "Unauthorized access: {context}")?;
                if let Some(s) = source {
                    write!(f, " - caused by: {s}")?;
                }
                Ok(())
            }
            DsmError::TimeError(msg) => write!(f, "Time error: {msg}"),
            DsmError::FeatureNotAvailable { feature, context } => {
                write!(f, "Feature not available: {feature}")?;
                if let Some(ctx) = context {
                    write!(f, " - context: {ctx}")?;
                }
                Ok(())
            }
            DsmError::Integrity { context, source } => {
                write!(f, "Integrity error: {context}")?;
                if let Some(s) = source {
                    write!(f, " - caused by: {s}")?;
                }
                Ok(())
            }
            DsmError::ContactNotFound(msg) => write!(f, "Contact not found: {msg}"),
            DsmError::RelationshipNotFound(msg) => write!(f, "Relationship not found: {msg}"),
            DsmError::InvalidContact(msg) => write!(f, "Invalid contact: {msg}"),
            DsmError::RequestNotFound(msg) => write!(f, "Request not found: {msg}"),
            DsmError::SerializationError(msg) => write!(f, "Serialization error: {msg}"),
            DsmError::InvalidSignature => write!(f, "Invalid signature"),
            DsmError::NotImplemented(msg) => write!(f, "Not implemented: {msg}"),
            DsmError::InvalidPublicKey => write!(f, "Invalid public key"),
            DsmError::InvalidSecretKey => write!(f, "Invalid secret key"),
            DsmError::InvalidKeyLength => write!(f, "Invalid key length"),
            DsmError::InvalidCiphertext => write!(f, "Invalid ciphertext"),
            DsmError::InvalidIndex => write!(f, "Invalid or out-of-bounds index"),
            DsmError::InvalidToken { token_id, context } => {
                write!(f, "Invalid token: {token_id}")?;
                if let Some(ctx) = context {
                    write!(f, " - context: {ctx}")?;
                }
                Ok(())
            }
            DsmError::Crypto(error) => {
                write!(f, "Cryptographic error: {}", error.context)?;
                if let Some(s) = &error.source {
                    write!(f, " - caused by: {s}")?;
                }
                Ok(())
            }
            DsmError::SystemError(msg) => write!(f, "System error: {msg}"),
            DsmError::FaucetDisabled => write!(f, "Faucet is currently disabled"),
            DsmError::FaucetNotAvailable => write!(f, "Faucet is not available on this network"),
            DsmError::ClockDrift {
                message,
                local_height,
                remote_height,
            } => {
                write!(
                    f,
                    "Clock drift detected: local_height={}, remote_height={}, {}",
                    local_height, remote_height, message
                )
            }
            DsmError::BitcoinDeposit {
                context,
                error_type,
                source,
            } => {
                write!(
                    f,
                    "Bitcoin deposit error [{}]: {context}",
                    error_type.as_str()
                )?;
                if let Some(s) = source {
                    write!(f, " - caused by: {s}")?;
                }
                Ok(())
            }
            DsmError::BitcoinWithdrawal {
                context,
                error_type,
                source,
            } => {
                write!(
                    f,
                    "Bitcoin withdrawal error [{}]: {context}",
                    error_type.as_str()
                )?;
                if let Some(s) = source {
                    write!(f, " - caused by: {s}")?;
                }
                Ok(())
            }
            DsmError::HtlcError {
                context,
                error_type,
                source,
            } => {
                write!(f, "HTLC error [{}]: {context}", error_type.as_str())?;
                if let Some(s) = source {
                    write!(f, " - caused by: {s}")?;
                }
                Ok(())
            }
        }
    }
}

impl Error for DsmError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            DsmError::Io(_) => None,
            DsmError::Other(_) => None,
            DsmError::InvalidToken { .. } => None,
            DsmError::Bluetooth(_) => None,
            DsmError::InvalidOperation(_) => None,
            DsmError::ZeroEffectTransition => None,
            DsmError::DeterministicSafety { .. } => None,
            DsmError::Generic { source: None, .. } => None,
            DsmError::Serialization { source, .. } => {
                source.as_ref().map(|s| s.as_ref() as &dyn Error)
            }
            DsmError::State(_) => None,
            DsmError::Generic { source, .. } => source.as_ref().map(|s| s.as_ref() as &dyn Error),
            // ...existing arms...
            DsmError::Crypto(_) => None,
            DsmError::Storage { source, .. } => source.as_ref().map(|s| s.as_ref() as &dyn Error),
            DsmError::Network { source, .. } => source.as_ref().map(|s| s.as_ref() as &dyn Error),
            DsmError::Internal { .. } => None,
            DsmError::Validation { .. } => None,

            DsmError::LockError => None,
            DsmError::StateMachine(_) => None,
            DsmError::NotFound { .. } => None,
            DsmError::InvalidParameter(_) => None,
            DsmError::Verification(_) => None,
            DsmError::Merkle(_) => None,
            DsmError::Relationship(_) => None,
            DsmError::BitcoinTapSafety { .. } => None,
            DsmError::Configuration { source, .. } => {
                source.as_ref().map(|s| s.as_ref() as &dyn Error)
            }
            DsmError::InsufficientBalance { .. } => None,
            DsmError::PolicyViolation { source, .. } => {
                source.as_ref().map(|s| s.as_ref() as &dyn Error)
            }
            DsmError::Unauthorized { source, .. } => {
                source.as_ref().map(|s| s.as_ref() as &dyn Error)
            }
            DsmError::TimeError(_) => None,
            DsmError::FeatureNotAvailable { .. } => None,
            DsmError::Integrity { source, .. } => source.as_ref().map(|s| s.as_ref() as &dyn Error),
            DsmError::ContactNotFound(_) => None,
            DsmError::RelationshipNotFound(_) => None,
            DsmError::InvalidContact(_) => None,
            DsmError::RequestNotFound(_) => None,
            DsmError::SerializationError(_) => None,
            DsmError::InvalidSignature => None,
            DsmError::NotImplemented(_) => None,
            DsmError::InvalidPublicKey => None,
            DsmError::InvalidSecretKey => None,
            DsmError::InvalidKeyLength => None,
            DsmError::InvalidCiphertext => None,
            DsmError::InvalidIndex => None,
            DsmError::InboxTokenInvalid(_) => None,
            DsmError::InvalidArgument(_) => None,
            DsmError::AlreadyExists(_) => None,
            DsmError::InvalidState(_) => None,
            DsmError::SystemError(_) => None,
            DsmError::FaucetDisabled => None,
            DsmError::FaucetNotAvailable => None,
            DsmError::ClockDrift { .. } => None,
            DsmError::Security { .. } => None,
            DsmError::BitcoinDeposit { source, .. } => {
                source.as_ref().map(|s| s.as_ref() as &dyn Error)
            }
            DsmError::BitcoinWithdrawal { source, .. } => {
                source.as_ref().map(|s| s.as_ref() as &dyn Error)
            }
            DsmError::HtlcError { source, .. } => source.as_ref().map(|s| s.as_ref() as &dyn Error),
        }
    }
}

// Implementation of common From traits for convenient error conversion

impl From<std::io::Error> for DsmError {
    fn from(error: std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::NotFound => {
                DsmError::not_found("Resource", Some(error.to_string()))
            }
            std::io::ErrorKind::PermissionDenied => {
                DsmError::storage("Permission denied", Some(error))
            }
            std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::AddrInUse
            | std::io::ErrorKind::AddrNotAvailable
            | std::io::ErrorKind::TimedOut => DsmError::network(error.to_string(), Some(error)),
            _ => DsmError::generic(format!("I/O error: {error}"), Some(error)),
        }
    }
}

impl From<std::fmt::Error> for DsmError {
    fn from(error: std::fmt::Error) -> Self {
        DsmError::generic("Formatting error", Some(error))
    }
}

impl From<std::str::Utf8Error> for DsmError {
    fn from(error: std::str::Utf8Error) -> Self {
        DsmError::SerializationError(format!("UTF-8 decoding error: {error}"))
    }
}

impl From<std::string::FromUtf8Error> for DsmError {
    fn from(error: std::string::FromUtf8Error) -> Self {
        DsmError::SerializationError(format!("UTF-8 string conversion error: {error}"))
    }
}

impl From<std::num::ParseIntError> for DsmError {
    fn from(error: std::num::ParseIntError) -> Self {
        DsmError::parsing("Integer parsing error", Some(error))
    }
}

impl From<std::num::ParseFloatError> for DsmError {
    fn from(error: std::num::ParseFloatError) -> Self {
        DsmError::Validation {
            context: "Float parsing error".to_string(),
            source: Some(error.to_string()),
        }
    }
}

impl From<std::convert::Infallible> for DsmError {
    fn from(_: std::convert::Infallible) -> Self {
        // This should never happen, but we need to handle the conversion
        DsmError::internal(
            "Infallible error occurred",
            None::<std::convert::Infallible>,
        )
    }
}

// No From<serde_json::Error> in core (JSON-free)

// Add From implementation for EnforcementError
impl From<crate::core::token::policy::policy_enforcement::EnforcementError> for DsmError {
    fn from(err: crate::core::token::policy::policy_enforcement::EnforcementError) -> Self {
        DsmError::PolicyViolation {
            token_id: "unknown".to_string(),
            message: err.to_string(),
            source: Some(Box::new(err)),
        }
    }
}

// This conversion must be implemented in the SDK crate, not in the core DSM crate.

#[cfg(test)]
mod tests {
    use super::*;

    // --- DeterministicSafetyClass ---

    #[test]
    fn deterministic_safety_class_as_str() {
        assert_eq!(
            DeterministicSafetyClass::ParentConsumed.as_str(),
            "ParentConsumed"
        );
        assert_eq!(
            DeterministicSafetyClass::StalePrecommit.as_str(),
            "StalePrecommit"
        );
        assert_eq!(
            DeterministicSafetyClass::TipMismatch.as_str(),
            "TipMismatch"
        );
    }

    #[test]
    fn deterministic_safety_class_equality_and_clone() {
        let a = DeterministicSafetyClass::ParentConsumed;
        let b = a;
        assert_eq!(a, b);
    }

    // --- Sub-error type as_str coverage ---

    #[test]
    fn bitcoin_error_type_as_str_all_variants() {
        let pairs = [
            (BitcoinErrorType::InvalidAddress, "InvalidAddress"),
            (BitcoinErrorType::InsufficientBalance, "InsufficientBalance"),
            (BitcoinErrorType::BroadcastFailure, "BroadcastFailure"),
            (BitcoinErrorType::ConfirmationTimeout, "ConfirmationTimeout"),
            (BitcoinErrorType::InvalidTransaction, "InvalidTransaction"),
            (BitcoinErrorType::NetworkError, "NetworkError"),
            (
                BitcoinErrorType::ScriptValidationError,
                "ScriptValidationError",
            ),
            (BitcoinErrorType::FeeEstimationError, "FeeEstimationError"),
            (BitcoinErrorType::UtxoSelectionError, "UtxoSelectionError"),
            (BitcoinErrorType::TransactionTooLarge, "TransactionTooLarge"),
            (BitcoinErrorType::InvalidSignature, "InvalidSignature"),
            (BitcoinErrorType::BlockNotFound, "BlockNotFound"),
            (BitcoinErrorType::TransactionNotFound, "TransactionNotFound"),
            (
                BitcoinErrorType::InsufficientConfirmations,
                "InsufficientConfirmations",
            ),
            (BitcoinErrorType::DustAmount, "DustAmount"),
            (BitcoinErrorType::InvalidNetwork, "InvalidNetwork"),
        ];
        for (variant, expected) in pairs {
            assert_eq!(variant.as_str(), expected);
        }
    }

    #[test]
    fn htlc_error_type_as_str_all_variants() {
        assert_eq!(HtlcErrorType::HashLockMismatch.as_str(), "HashLockMismatch");
        assert_eq!(HtlcErrorType::AlreadyClaimed.as_str(), "AlreadyClaimed");
        assert_eq!(HtlcErrorType::AmountMismatch.as_str(), "AmountMismatch");
    }

    // --- DsmError constructors ---

    #[test]
    fn crypto_constructor_without_source() {
        let err = DsmError::crypto("bad key", None::<String>);
        let msg = format!("{err}");
        assert!(msg.contains("bad key"));
    }

    #[test]
    fn state_machine_constructor() {
        let err = DsmError::state_machine("invalid transition");
        assert!(matches!(err, DsmError::StateMachine(ref m) if m == "invalid transition"));
    }

    #[test]
    fn not_found_constructor() {
        let err = DsmError::not_found("Token", Some("tok_123"));
        let msg = format!("{err}");
        assert!(msg.contains("Token"));
        assert!(msg.contains("tok_123"));
    }

    #[test]
    fn internal_constructor_with_source() {
        let err = DsmError::internal("bug", Some("root cause"));
        let msg = format!("{err}");
        assert!(msg.contains("bug"));
        assert!(msg.contains("root cause"));
    }

    #[test]
    fn invalid_parameter_constructor() {
        let err = DsmError::invalid_parameter("negative amount");
        assert!(matches!(err, DsmError::InvalidParameter(ref m) if m == "negative amount"));
    }

    #[test]
    fn deterministic_safety_constructor() {
        let err =
            DsmError::deterministic_safety(DeterministicSafetyClass::TipMismatch, "tips diverged");
        let msg = format!("{err}");
        assert!(msg.contains("TipMismatch"));
        assert!(msg.contains("tips diverged"));
    }

    #[test]
    fn lock_error_constructor() {
        let err = DsmError::lock_error();
        assert!(matches!(err, DsmError::LockError));
        assert_eq!(format!("{err}"), "Failed to acquire lock");
    }

    // --- is_recoverable ---

    #[test]
    fn is_recoverable_true_for_network() {
        let err = DsmError::Network {
            context: "timeout".into(),
            source: None,
            entity: String::new(),
            details: None,
        };
        assert!(err.is_recoverable());
    }

    #[test]
    fn is_recoverable_true_for_storage() {
        let err = DsmError::Storage {
            context: "disk full".into(),
            source: None,
        };
        assert!(err.is_recoverable());
    }

    #[test]
    fn is_recoverable_true_for_lock_error() {
        assert!(DsmError::LockError.is_recoverable());
    }

    #[test]
    fn is_recoverable_false_for_serialization() {
        let err = DsmError::Serialization {
            context: "bad proto".into(),
            source: None,
            entity: "State".into(),
            details: None,
        };
        assert!(!err.is_recoverable());
    }

    #[test]
    fn is_recoverable_false_for_state() {
        assert!(!DsmError::State("bad".into()).is_recoverable());
    }

    #[test]
    fn is_recoverable_false_for_deterministic_safety() {
        let err =
            DsmError::deterministic_safety(DeterministicSafetyClass::ParentConsumed, "consumed");
        assert!(!err.is_recoverable());
    }

    // --- Display coverage ---

    #[test]
    fn display_serialization_with_details_and_source() {
        let src: Box<dyn Error + Send + Sync> = Box::new(std::fmt::Error);
        let err = DsmError::Serialization {
            context: "encoding".into(),
            source: Some(src),
            entity: "Envelope".into(),
            details: Some("field missing".into()),
        };
        let msg = format!("{err}");
        assert!(msg.contains("Envelope"));
        assert!(msg.contains("encoding"));
        assert!(msg.contains("field missing"));
        assert!(msg.contains("caused by"));
    }

    #[test]
    fn display_clock_drift() {
        let err = DsmError::ClockDrift {
            message: "diverged".into(),
            local_height: 10,
            remote_height: 20,
        };
        let msg = format!("{err}");
        assert!(msg.contains("10"));
        assert!(msg.contains("20"));
        assert!(msg.contains("diverged"));
    }

    #[test]
    fn display_unit_variants() {
        assert_eq!(
            format!("{}", DsmError::InvalidSignature),
            "Invalid signature"
        );
        assert_eq!(
            format!("{}", DsmError::InvalidPublicKey),
            "Invalid public key"
        );
        assert_eq!(
            format!("{}", DsmError::InvalidSecretKey),
            "Invalid secret key"
        );
        assert_eq!(
            format!("{}", DsmError::InvalidKeyLength),
            "Invalid key length"
        );
        assert_eq!(
            format!("{}", DsmError::InvalidCiphertext),
            "Invalid ciphertext"
        );
        assert_eq!(
            format!("{}", DsmError::InvalidIndex),
            "Invalid or out-of-bounds index"
        );
        assert_eq!(
            format!("{}", DsmError::FaucetDisabled),
            "Faucet is currently disabled"
        );
        assert_eq!(
            format!("{}", DsmError::FaucetNotAvailable),
            "Faucet is not available on this network"
        );
    }

    #[test]
    fn display_bitcoin_tap_safety() {
        let err = DsmError::BitcoinTapSafety {
            invariant: "dust_floor".into(),
            message: "below 546 sats".into(),
        };
        let msg = format!("{err}");
        assert!(msg.contains("dust_floor"));
        assert!(msg.contains("below 546 sats"));
    }

    #[test]
    fn display_feature_not_available() {
        let err = DsmError::FeatureNotAvailable {
            feature: "ble".into(),
            context: Some("not compiled".into()),
        };
        let msg = format!("{err}");
        assert!(msg.contains("ble"));
        assert!(msg.contains("not compiled"));
    }

    // --- From impls ---

    #[test]
    fn from_io_error_not_found() {
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "gone");
        let dsm: DsmError = io_err.into();
        assert!(matches!(dsm, DsmError::NotFound { .. }));
    }

    #[test]
    fn from_io_error_permission_denied() {
        let io_err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "forbidden");
        let dsm: DsmError = io_err.into();
        assert!(matches!(dsm, DsmError::Storage { .. }));
    }

    #[test]
    fn from_io_error_connection_refused() {
        let io_err = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused");
        let dsm: DsmError = io_err.into();
        assert!(matches!(dsm, DsmError::Network { .. }));
    }

    #[test]
    fn from_fmt_error() {
        let dsm: DsmError = std::fmt::Error.into();
        assert!(matches!(dsm, DsmError::Generic { .. }));
    }

    #[test]
    fn from_utf8_error() {
        let bad = vec![0xFF, 0xFE];
        let utf8_err = std::str::from_utf8(&bad).unwrap_err();
        let dsm: DsmError = utf8_err.into();
        assert!(matches!(dsm, DsmError::SerializationError(_)));
    }

    #[test]
    fn from_parse_int_error() {
        let e = "abc".parse::<i32>().unwrap_err();
        let dsm: DsmError = e.into();
        assert!(matches!(dsm, DsmError::Validation { .. }));
    }

    #[test]
    fn from_parse_float_error() {
        let e = "xyz".parse::<f64>().unwrap_err();
        let dsm: DsmError = e.into();
        assert!(matches!(dsm, DsmError::Validation { .. }));
    }

    // --- Error trait source() ---

    #[test]
    fn error_source_is_none_for_simple_variants() {
        let err = DsmError::InvalidSignature;
        assert!(err.source().is_none());
    }

    #[test]
    fn error_source_present_for_storage_with_source() {
        let inner = std::io::Error::other("disk");
        let err = DsmError::storage("write failed", Some(inner));
        assert!(err.source().is_some());
    }
}
