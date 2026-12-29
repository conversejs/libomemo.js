import { internalCrypto, getRandomBytes } from "./crypto";
import { isNonNegativeInteger, isPositiveInteger } from "./helpers";
import { getProtocolProfile } from "./session/protocol-profile";
import { KeyId, OMEMOVersion } from "./session/types";
import { KeyPair, PreKey, SignedPreKey } from "./types";

/** Helpers for generating cryptographic keys for OMEMO. */
export const KeyHelper = {
    generateIdentityKeyPair(): Promise<KeyPair> {
        return internalCrypto.createKeyPair();
    },

    generateRegistrationId(): number {
        const registrationId = new Uint16Array(getRandomBytes(2))[0];
        return registrationId & 0x3fff;
    },

    async generateSignedPreKey(
        identityKeyPair: KeyPair,
        signedKeyId: number,
        version: OMEMOVersion
    ): Promise<SignedPreKey> {
        if (
            !(identityKeyPair.privKey instanceof ArrayBuffer) ||
            identityKeyPair.privKey.byteLength !== 32 ||
            !(identityKeyPair.pubKey instanceof ArrayBuffer) ||
            identityKeyPair.pubKey.byteLength !== 33
        ) {
            throw new TypeError("Invalid argument for identityKeyPair");
        }
        if (!isNonNegativeInteger(signedKeyId)) {
            throw new TypeError(`Invalid argument for signedKeyId: ${String(signedKeyId)}`);
        }

        const keyPair = await internalCrypto.createKeyPair();
        // The identity key signs the SPK in the encoding required by the version:
        // 0.3.0 over the 33-byte form, omemo:2 over the raw 32-byte Curve25519 form.
        const signatureData = getProtocolProfile(version).signedPreKeySignatureData(keyPair.pubKey);
        const sig = await internalCrypto.Ed25519Sign(identityKeyPair.privKey, signatureData);
        return {
            keyId: signedKeyId,
            keyPair,
            signature: sig,
        };
    },

    async generatePreKey(keyId: KeyId): Promise<PreKey> {
        // XEP-0384 only allows PreKey ids from 1 upwards.
        if (!isPositiveInteger(keyId)) {
            throw new TypeError(`Invalid argument for keyId: ${keyId}`);
        }

        return {
            keyId,
            keyPair: await internalCrypto.createKeyPair(),
        };
    },
};
