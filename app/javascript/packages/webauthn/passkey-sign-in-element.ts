import { trackError } from '@18f/identity-analytics';
import verifyWebauthnDevice from './verify-webauthn-device';
import isExpectedWebauthnError from './is-expected-error';

export interface PasskeySignInDataset extends DOMStringMap {
  userChallenge: string;
}

/**
 * Lets a user sign in with a passkey (face or touch unlock) directly from the sign-in page, without
 * first entering an email address and password.
 *
 * Two entry points are offered, both resulting in the same form submission:
 *
 * - Passkey autofill ("conditional mediation"), where supported: the browser offers the user's
 *   passkey alongside saved passwords when the email field is focused. The request is started as
 *   soon as the page loads and stays pending until the user picks a passkey.
 * - A button, which shows the browser's passkey dialog.
 */
class PasskeySignInElement extends HTMLElement {
  dataset: PasskeySignInDataset;

  #abortController?: AbortController;

  async connectedCallback() {
    if (!window.PublicKeyCredential) {
      return;
    }

    this.button.hidden = false;
    this.button.addEventListener('click', this.#handleClick);

    if (await this.isConditionalMediationAvailable()) {
      this.request('conditional');
    }
  }

  disconnectedCallback() {
    this.button.removeEventListener('click', this.#handleClick);
    this.#abortController?.abort();
  }

  get form(): HTMLFormElement {
    return this.querySelector('form')!;
  }

  get button(): HTMLButtonElement {
    return this.querySelector('.passkey-sign-in__button')!;
  }

  get userChallenge(): string {
    return this.dataset.userChallenge;
  }

  async isConditionalMediationAvailable(): Promise<boolean> {
    try {
      return !!(await window.PublicKeyCredential.isConditionalMediationAvailable?.());
    } catch {
      return false;
    }
  }

  async request(mediation?: CredentialMediationRequirement) {
    // Only one WebAuthn request can be pending at a time, so a request from the button replaces a
    // pending autofill request.
    this.#abortController?.abort();
    const abortController = new AbortController();
    this.#abortController = abortController;

    try {
      const result = await verifyWebauthnDevice({
        userChallenge: this.userChallenge,
        credentials: [],
        // Without a password, the passkey is the only authenticator, so it must verify the user
        // (biometric or device PIN) to count as multi-factor.
        userVerification: 'required',
        mediation,
        signal: abortController.signal,
      });
      if (abortController.signal.aborted) {
        // A request which was replaced must not submit, even if it resolved in the meantime.
        return;
      }

      this.setInputValue('credential_id', result.credentialId);
      this.setInputValue('authenticator_data', result.authenticatorData);
      this.setInputValue('client_data_json', result.clientDataJSON);
      this.setInputValue('signature', result.signature);
    } catch (error) {
      if (abortController.signal.aborted) {
        return;
      }

      const isExpectedError = isExpectedWebauthnError(error, { isVerifying: true });
      if (!isExpectedError) {
        trackError(error, { errorId: 'passkeySignIn' });
      }

      if (mediation === 'conditional') {
        // Autofill is an enhancement. If it fails, the user can still sign in with the button or
        // with their email address and password.
        return;
      }

      if (isExpectedError) {
        // The user dismissed the dialog. Leave the page as it was, with autofill available again.
        if (await this.isConditionalMediationAvailable()) {
          this.request('conditional');
        }
        return;
      }

      this.setInputValue('webauthn_error', error.name);
    }

    this.form.submit();
  }

  setInputValue(name: string, value: string) {
    const input = this.querySelector<HTMLInputElement>(`[name="${name}"]`)!;
    input.value = value;
  }

  #handleClick = () => {
    this.request();
  };
}

declare global {
  interface HTMLElementTagNameMap {
    'lg-passkey-sign-in': PasskeySignInElement;
  }
}

if (!customElements.get('lg-passkey-sign-in')) {
  customElements.define('lg-passkey-sign-in', PasskeySignInElement);
}

export default PasskeySignInElement;
