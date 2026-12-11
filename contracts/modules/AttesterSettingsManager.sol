// SPDX-License-Identifier: CC0-1.0
pragma solidity 0.8.37;

import "../structs/AttesterSettings.sol";

import "../interfaces/IAttesterSettingsManager.sol";

contract AttesterSettingsManager is IAttesterSettingsManager {
    /// @notice The settings each attester declared. Empty if the attester never set any.
    mapping(address attester => AttesterSettings) private _attesterSettings;

    /// @notice Replace the caller's settings: its profile URI and its declared attestation formats.
    ///
    ///         The profile is display-only metadata and MUST NOT be used as trust input, the declared
    ///         formats are functional hints wallets MAY act on, and the declared revocation controllers
    ///         are where wallets MUST check revocation.
    ///         The registry checks nothing here and never calls a revocation controller.
    ///         See 'AttesterSettings' for the meaning of each field.
    ///
    /// @param settings  The new settings. Replaces all previous settings, empty fields clear them.
    function updateAttesterSettings(AttesterSettings calldata settings) external {
        _attesterSettings[msg.sender] = settings;
        emit AttesterSettingsUpdated(msg.sender, settings);
    }

    /// @notice The attester's current settings, or empty settings if it never set any.
    /// @param attester  The queried attester address.
    /// @return settings  The attester's settings.
    function getAttesterSettings(address attester) external view returns (AttesterSettings memory settings) {
        return _attesterSettings[attester];
    }
}
