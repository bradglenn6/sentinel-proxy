export type PqcSignatureAlgorithm = 'ML-DSA-65' | 'ML-DSA-87';

export interface PqcSignatureVerifier {
  readonly algorithm: PqcSignatureAlgorithm;
  verify(input: {
    message: Uint8Array;
    signature: Uint8Array;
    publicKey: Uint8Array;
  }): Promise<boolean>;
}

export interface PqcKeyResolver {
  resolve(keyId: string): Promise<Uint8Array | undefined>;
}
