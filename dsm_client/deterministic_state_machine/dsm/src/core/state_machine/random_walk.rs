// SPDX-License-Identifier: MIT OR Apache-2.0

//! Random walk verification for commitment proofs.
//!
//! Provides functionality for verifying the validity of commitments without
//! revealing the underlying data. Uses hashed commitment data as a seed for
//! a deterministic random walk that generates coordinates in 3D space.
//! The coordinates can then be verified against the hash of the data without
//! revealing the data itself.
/// Provides functionality for generating random walk coordinates and verifying them.
///
/// (Doc example removed: it referenced the deleted verify_state_transition
/// helper and used `state.hash[0] as u64` reads that broke after §4.3
/// state_number deletion. The canonical primitives — generate_seed and
/// generate_positions — remain and are demonstrated by the unit tests.)
//
// Implementation of random walk verification algorithms as described in the whitepaper
pub mod algorithms {
    use crate::types::error::DsmError;
    use blake3::Hash;
    use crate::crypto::blake3::dsm_domain_hasher;
    use std::convert::TryInto;

    // Default constants for random walk verification
    const DEFAULT_DIMENSIONS: usize = 3;
    const DEFAULT_STEP_COUNT: usize = 64;
    const DEFAULT_MAX_COORDINATE: u32 = 1_000_000;
    const HASH_SIZE: usize = 32; // Blake3 produces 32-byte hashes

    /// Configuration parameters for random walk generation
    pub struct RandomWalkConfig {
        /// Number of dimensions for the random walk space
        pub dimensions: usize,
        /// Number of positions to generate in the sequence
        pub step_count: usize,
        /// Maximum coordinate value in any dimension
        pub max_coordinate: u32,
    }

    impl Default for RandomWalkConfig {
        fn default() -> Self {
            RandomWalkConfig {
                dimensions: DEFAULT_DIMENSIONS,
                step_count: DEFAULT_STEP_COUNT,
                max_coordinate: DEFAULT_MAX_COORDINATE,
            }
        }
    }

    /// A position in the random walk sequence
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Position(pub Vec<i32>);

    impl Default for Position {
        fn default() -> Self {
            Self(vec![0; DEFAULT_DIMENSIONS])
        }
    }

    /// Generate a seed for the deterministic random walk
    ///
    /// As described in the whitepaper section 3.1, the seed is generated from input data
    /// using a cryptographic hash function: Seed = H(Sn || ExternalData || P)
    ///
    /// # Arguments
    ///
    /// * `state` - Current state hash
    /// * `external_data` - External data or parameters
    /// * `additional_params` - Optional additional parameters
    ///
    /// # Returns
    ///
    /// * `Hash` - The generated seed as a hash value
    pub fn generate_seed(
        state: &Hash,
        external_data: &[u8],
        additional_params: Option<&[u8]>,
    ) -> Hash {
        let mut hasher = dsm_domain_hasher(crate::common::domain_tags::TAG_DSM_WALK_SEED);

        // Add state hash
        hasher.update(state.as_bytes());

        // Add external data
        hasher.update(external_data);

        // Add additional parameters if provided
        if let Some(params) = additional_params {
            hasher.update(params);
        }

        // Finalize and return the hash
        Hash::from(*hasher.finalize().as_bytes())
    }

    /// Generate a deterministic random walk position sequence from a seed
    ///
    /// As described in the whitepaper section 3.1, the positions are generated using
    /// a deterministic random walk algorithm: Positions = RW(Seed, n)
    ///
    /// # Arguments
    ///
    /// * `seed` - Seed value derived from input data
    /// * `config` - Optional configuration parameters
    ///
    /// # Returns
    ///
    /// * `Result<Vec<Position>, DsmError>` - The resulting position sequence or error
    pub fn generate_positions(
        seed: &Hash,
        config: Option<RandomWalkConfig>,
    ) -> Result<Vec<Position>, DsmError> {
        let config = config.unwrap_or_default();

        // Validate configuration parameters
        if config.dimensions == 0 {
            return Err(DsmError::invalid_parameter(
                "Dimensions must be greater than 0".to_string(),
            ));
        }
        if config.step_count == 0 {
            return Err(DsmError::invalid_parameter(
                "Step count must be greater than 0".to_string(),
            ));
        }

        // Initialize pseudorandom number generator from seed
        let mut positions = Vec::with_capacity(config.step_count);
        let seed_bytes = seed.as_bytes();

        // Generate positions using the seed to drive the PRNG
        let mut current_hash = *seed_bytes;

        for _ in 0..config.step_count {
            // Create a new position
            let mut position = Vec::with_capacity(config.dimensions);

            // Generate coordinates for this position
            for d in 0..config.dimensions {
                // Use 4 bytes of the hash for each coordinate to ensure uniform distribution
                let offset = (d % (HASH_SIZE / 4)) * 4;

                // Convert 4 bytes to u32 and then to signed i32 within max_coordinate range
                let bytes: [u8; 4] = current_hash[offset..offset + 4].try_into().map_err(|e| {
                    DsmError::internal("Failed to convert hash bytes to array".to_string(), Some(e))
                })?;

                let value = u32::from_le_bytes(bytes) % (2 * config.max_coordinate);
                let coordinate = (value as i32) - (config.max_coordinate as i32);

                position.push(coordinate);
            }

            // Add this position to our sequence
            positions.push(Position(position));

            // Update the hash for the next position
            let mut hasher = dsm_domain_hasher(crate::common::domain_tags::TAG_DSM_WALK_STEP);
            hasher.update(&current_hash);
            current_hash = *hasher.finalize().as_bytes();
        }

        Ok(positions)
    }

    /// Generate random walk verification for a forward commitment
    ///
    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::crypto::blake3::dsm_domain_hasher;

        struct TestCsprng {
            current: [u8; 32],
        }

        impl TestCsprng {
            fn new(seed: &[u8]) -> Self {
                // Use domain-separated hash so test CSPRNG is unambiguously distinct from
                // production random-walk hashing (tag = "DSM/test-csprng-seed").
                let mut hasher =
                    dsm_domain_hasher(crate::common::domain_tags::TAG_DSM_TEST_CSPRNG_SEED);
                hasher.update(seed);
                TestCsprng {
                    current: *hasher.finalize().as_bytes(),
                }
            }

            fn next_u32(&mut self) -> u32 {
                let mut hasher =
                    dsm_domain_hasher(crate::common::domain_tags::TAG_DSM_TEST_CSPRNG_NEXT);
                hasher.update(&self.current);
                self.current = *hasher.finalize().as_bytes();
                match self.current[0..4].try_into() {
                    Ok(bytes) => u32::from_le_bytes(bytes),
                    Err(_) => {
                        // Blake3 always produces 32 bytes, so this should never happen
                        // If it does, return a default value
                        0
                    }
                }
            }

            fn next_i32_range(&mut self, min: i32, max: i32) -> i32 {
                let range = (max - min) as u32;
                (self.next_u32() % range) as i32 + min
            }
        }

        #[test]
        fn test_csprng() {
            let seed = b"test_seed";
            let mut rng = TestCsprng::new(seed);
            let num1 = rng.next_u32();
            let num2 = rng.next_u32();
            assert_ne!(num1, num2);

            // Test next_i32_range
            let min = -100;
            let max = 100;
            let num = rng.next_i32_range(min, max);
            assert!(num >= min && num < max);
        }

        #[test]
        fn test_generate_seed() {
            let state = blake3::hash(b"test_state");
            let external_data = b"test_data";

            let seed1 = generate_seed(&state, external_data, None);
            let seed2 = generate_seed(&state, external_data, None);

            // Same inputs should produce the same seed
            assert_eq!(seed1, seed2);

            // Different inputs should produce different seeds
            let seed3 = generate_seed(&state, b"different_data", None);
            assert_ne!(seed1, seed3);
        }

        #[test]
        fn test_generate_positions() {
            let seed = blake3::hash(b"test_seed");

            // Default configuration
            let positions1 = generate_positions(&seed, None)
                .map_err(|_| DsmError::internal(0.to_string(), None::<std::convert::Infallible>))
                .unwrap();
            assert_eq!(positions1.len(), DEFAULT_STEP_COUNT);
            assert_eq!(positions1[0].0.len(), DEFAULT_DIMENSIONS);

            // Same seed should produce the same positions
            let positions2 = generate_positions(&seed, None)
                .map_err(|_| DsmError::internal(0.to_string(), None::<std::convert::Infallible>))
                .unwrap();
            assert_eq!(positions1, positions2);

            // Different seed should produce different positions
            let different_seed = blake3::hash(b"different_seed");
            let positions3 = generate_positions(&different_seed, None)
                .map_err(|_| DsmError::internal(0.to_string(), None::<std::convert::Infallible>))
                .unwrap();
            assert_ne!(positions1, positions3);

            // Custom configuration
            let config = RandomWalkConfig {
                dimensions: 2,
                step_count: 10,
                max_coordinate: 100,
            };

            let positions4 = generate_positions(&seed, Some(config))
                .map_err(|_| DsmError::internal(0.to_string(), None::<std::convert::Infallible>))
                .unwrap();
            assert_eq!(positions4.len(), 10);
            assert_eq!(positions4[0].0.len(), 2);

            // Ensure coordinates are within range
            for position in &positions4 {
                for coordinate in &position.0 {
                    assert!(*coordinate >= -100 && *coordinate <= 100);
                }
            }
        }
    }
}
