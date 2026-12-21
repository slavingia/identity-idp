import { base64ToArrayBuffer, arrayBufferToBase64 } from '@18f/identity-webauthn';

export interface VerifyCredentialDescriptor {
  id: string;

  transports: null | AuthenticatorTransport[];
}

interface VerifyOptions {
  userChallenge: string;

  /**
   * Credentials the user may authenticate with. An empty array allows any discoverable credential
   * (passkey) for the relying party, which is how a user is identified before they've signed in.
   */
  credentials: VerifyCredentialDescriptor[];

  /**
   * Whether the authenticator must verify the user (biometric or device PIN). Defaults to
   * "discouraged", since a second factor only needs to prove possession.
   */
  userVerification?: UserVerificationRequirement;

  /**
   * Use "conditional" to offer passkeys through the browser's form autofill instead of a modal
   * dialog.
   */
  mediation?: CredentialMediationRequirement;

  /**
   * Signal to abort a pending request, such as a conditional request superseded by a modal one.
   */
  signal?: AbortSignal;
}

interface VerifyResult {
  credentialId: string;

  authenticatorData: string;

  clientDataJSON: string;

  signature: string;
}

const mapVerifyCredential = (
  credential: VerifyCredentialDescriptor,
): PublicKeyCredentialDescriptor => ({
  type: 'public-key',
  id: base64ToArrayBuffer(credential.id),
  transports: credential.transports || undefined,
});

async function verifyWebauthnDevice({
  userChallenge,
  credentials,
  userVerification = 'discouraged',
  mediation,
  signal,
}: VerifyOptions): Promise<VerifyResult> {
  const options: CredentialRequestOptions = {
    publicKey: {
      challenge: new Uint8Array(JSON.parse(userChallenge)),
      rpId: window.location.hostname,
      allowCredentials: credentials.map(mapVerifyCredential),
      userVerification,
      timeout: 800000,
    },
  };

  if (mediation) {
    options.mediation = mediation;
  }

  if (signal) {
    options.signal = signal;
  }

  const credential = (await navigator.credentials.get(options)) as PublicKeyCredential;

  const response = credential.response as AuthenticatorAssertionResponse;

  return {
    credentialId: arrayBufferToBase64(credential.rawId),
    authenticatorData: arrayBufferToBase64(response.authenticatorData),
    clientDataJSON: arrayBufferToBase64(response.clientDataJSON),
    signature: arrayBufferToBase64(response.signature),
  };
}

export default verifyWebauthnDevice;
