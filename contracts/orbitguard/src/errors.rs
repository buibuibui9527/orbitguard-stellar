use soroban_sdk::contracterror;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum OrbitError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    InvalidAmount = 3,
    InvalidPolicy = 4,
    AgentNotFound = 5,
    AgentFrozen = 6,
    ExceedsPerTxLimit = 7,
    ExceedsDailyLimit = 8,
    MerchantNotAllowed = 9,
    InsufficientAgentBudget = 10,
    EscrowAlreadyExists = 11,
    EscrowNotFound = 12,
    EscrowAlreadyResolved = 13,
    InvalidDeadline = 14,
    DeadlineNotReached = 15,
    DeadlineExpired = 16,
    InvalidProofHash = 17,
    PqGuardianNotConfigured = 18,
    InvalidNonce = 19,
    MathOverflow = 20,
}
