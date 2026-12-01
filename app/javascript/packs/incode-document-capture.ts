export interface IncodeSession {
  token: string;
}

export interface IncodeCameraOptions {
  token: IncodeSession;
  onSuccess: () => void | Promise<void>;
  onError?: (error: unknown) => void;
}

export interface IncodeSdkInstance {
  initialize?: () => Promise<void>;
  sendFingerprint?: (options: { token: string }) => Promise<unknown>;
  renderCamera: (
    side: 'front' | 'back' | 'passport',
    container: HTMLElement,
    options: IncodeCameraOptions,
  ) => void;
  processId: (options: { token: string }) => Promise<unknown>;
}

export interface IncodeOnBoardingGlobal {
  create: (config: { apiURL?: string }) => IncodeSdkInstance;
}

declare global {
  interface Window {
    OnBoarding?: IncodeOnBoardingGlobal;
    initializeIncodeDocumentCapture?: typeof initialize;
  }
}

export interface InitializeOptions {
  root?: ParentNode;
  onBoarding?: IncodeOnBoardingGlobal;
  navigate?: (url: string) => void;
}

function defaultNavigate(url: string) {
  window.location.href = url;
}

export async function initialize({
  root = document,
  onBoarding = window.OnBoarding,
  navigate = defaultNavigate,
}: InitializeOptions = {}) {
  const appRoot = root.querySelector<HTMLElement>('#incode-document-capture');
  const cameraContainer = root.querySelector<HTMLElement>('#incode-camera-container');

  if (!appRoot || !cameraContainer || !onBoarding) {
    return;
  }

  const { idType = '', apiUrl = '', sessionToken = '', updateUrl = '' } = appRoot.dataset;
  if (!sessionToken) {
    return;
  }

  const incode = onBoarding.create({
    apiURL: apiUrl,
  });

  if (typeof incode.initialize === 'function') {
    await incode.initialize();
  }

  if (typeof incode.sendFingerprint === 'function') {
    await incode.sendFingerprint({ token: sessionToken }).catch(() => {});
  }

  const session: IncodeSession = { token: sessionToken };

  const completeSubmission = async () => {
    await incode.processId({ token: session.token });
    navigate(updateUrl);
  };

  if (idType === 'passport') {
    incode.renderCamera('passport', cameraContainer, {
      token: session,
      onSuccess: completeSubmission,
    });
    return;
  }

  incode.renderCamera('front', cameraContainer, {
    token: session,
    onSuccess: () => {
      incode.renderCamera('back', cameraContainer, {
        token: session,
        onSuccess: completeSubmission,
      });
    },
  });
}

if (typeof window !== 'undefined') {
  window.initializeIncodeDocumentCapture = initialize;
}

if (process.env.NODE_ENV !== 'test') {
  initialize();
}
