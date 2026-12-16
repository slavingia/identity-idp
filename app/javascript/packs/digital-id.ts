import { request } from '@18f/identity-request';

interface DigitalCredentialRequest {
  protocol: string;
  data: unknown;
}

interface DigitalCredentialResponse {
  protocol: string;
  data: unknown;
}

/**
 * Whether the browser can ask a wallet for a digital credential, and for which of the offered
 * protocols. Browsers that have the Digital Credentials API but predate
 * `userAgentAllowsProtocol` are asked for every protocol and choose among them.
 */
export function supportedRequests(
  requests: DigitalCredentialRequest[],
  global: any = window,
): DigitalCredentialRequest[] {
  const { DigitalCredential } = global;
  if (typeof DigitalCredential === 'undefined') {
    return [];
  }
  if (typeof DigitalCredential.userAgentAllowsProtocol !== 'function') {
    return requests;
  }
  return requests.filter(({ protocol }) => DigitalCredential.userAgentAllowsProtocol(protocol));
}

export function isAvailable(global: any = window): boolean {
  return typeof global.DigitalCredential !== 'undefined';
}

export function initialize(root: HTMLElement) {
  const button = root.querySelector<HTMLButtonElement>('.js-digital-id-button')!;
  const error = root.querySelector<HTMLElement>('.js-digital-id-error')!;
  const { requestUrl, submitUrl } = root.dataset;
  root.classList.remove('display-none');

  button.addEventListener('click', async () => {
    button.disabled = true;
    error.classList.add('display-none');
    try {
      const { requests } = await request<{ requests: DigitalCredentialRequest[] }>(requestUrl!, {
        method: 'POST',
      });
      const credential = (await navigator.credentials.get({
        mediation: 'required',
        digital: { requests: supportedRequests(requests) },
      } as CredentialRequestOptions)) as unknown as DigitalCredentialResponse;
      await request(submitUrl!, {
        method: 'POST',
        json: { protocol: credential.protocol, data: credential.data },
      });
      document.querySelector<HTMLFormElement>('.js-digital-id-continue')!.submit();
    } catch {
      error.classList.remove('display-none');
      button.disabled = false;
    }
  });
}

if (process.env.NODE_ENV !== 'test') {
  const root = document.querySelector<HTMLElement>('.js-digital-id');
  if (root && isAvailable()) {
    initialize(root);
  }
}
