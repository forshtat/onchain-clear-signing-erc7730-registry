// SPDX-License-Identifier: CC0-1.0
pragma solidity 0.8.37;

/// @notice An attestation format an attester declares to use, with its optional revocation controller.
struct AttestationFormatSettings {
    /// The declared attestation format identifier, calculated as 'keccak256("erc7730.attestation.<format>")'.
    bytes32 attestationFormatId;
    /// The contract implementing 'IRevocationController' that wallets MUST ask whether an attestation
    /// of this format was revoked, or address(0) for none, meaning this attester's attestations of this
    /// format cannot be revoked. This holds for the EAS off-chain format too: a revocation recorded on
    /// the canonical EAS contract counts only if that contract is declared here.
    /// The registry never calls it, does not interpret the identifiers it accepts, and does not
    /// check that it is a contract. The controller is chosen by the attester, so wallets that use it extend
    /// the trust they already place in that attester and nothing more.
    address revocationController;
}
