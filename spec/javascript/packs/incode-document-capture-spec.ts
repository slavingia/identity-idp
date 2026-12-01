import sinon from 'sinon';
import {
  initialize,
  type IncodeCameraOptions,
  type IncodeOnBoardingGlobal,
  type IncodeSdkInstance,
} from '../../../app/javascript/packs/incode-document-capture';

describe('incode-document-capture', () => {
  const apiUrl = 'https://fake-incode-api.test/0';
  const sessionToken = 'incode-session-token';
  const updateUrl = 'https://example.test/verify/incode/document_capture_update';

  afterEach(() => {
    document.body.innerHTML = '';
  });

  function buildPage(token = sessionToken, idType = 'state_id_card') {
    document.body.innerHTML = `
      <div
        id="incode-document-capture"
        data-id-type="${idType}"
        data-api-url="${apiUrl}"
        data-session-token="${token}"
        data-update-url="${updateUrl}"
      >
        <div id="incode-camera-container"></div>
      </div>
    `;

    return {
      cameraContainer: document.querySelector<HTMLElement>('#incode-camera-container')!,
    };
  }

  function createMockOnBoarding() {
    const sdkInstance = {
      initialize: sinon.stub().resolves(),
      sendFingerprint: sinon.stub().resolves(),
      renderCamera: sinon.stub(),
      processId: sinon.stub().resolves({ success: true }),
    };

    const onBoarding: IncodeOnBoardingGlobal = {
      create: sinon.stub().returns(sdkInstance as unknown as IncodeSdkInstance),
    };

    return { onBoarding, sdkInstance };
  }

  it('initializes the Incode SDK with apiURL only and sends device fingerprint with sessionToken', async () => {
    buildPage();
    const { onBoarding, sdkInstance } = createMockOnBoarding();
    const navigate = sinon.stub();

    await initialize({ onBoarding, navigate });

    expect(onBoarding.create).to.have.been.calledOnceWithExactly({
      apiURL: apiUrl,
    });
    expect(sdkInstance.initialize).to.have.been.calledOnce();
    expect(sdkInstance.sendFingerprint).to.have.been.calledOnceWithExactly({
      token: sessionToken,
    });
  });

  it('captures front and back of State ID using sessionToken, processes ID, and redirects to updateUrl', async () => {
    const { cameraContainer } = buildPage();
    const { onBoarding, sdkInstance } = createMockOnBoarding();
    const navigate = sinon.stub();

    await initialize({ onBoarding, navigate });

    expect(sdkInstance.renderCamera).to.have.been.calledOnce();
    expect(sdkInstance.renderCamera.firstCall.args[0]).to.equal('front');
    expect(sdkInstance.renderCamera.firstCall.args[1]).to.equal(cameraContainer);

    const frontOptions = sdkInstance.renderCamera.firstCall.args[2] as IncodeCameraOptions;
    expect(frontOptions.token).to.deep.equal({ token: sessionToken });
    frontOptions.onSuccess();

    expect(sdkInstance.renderCamera).to.have.been.calledTwice();
    expect(sdkInstance.renderCamera.secondCall.args[0]).to.equal('back');
    expect(sdkInstance.renderCamera.secondCall.args[1]).to.equal(cameraContainer);

    const backOptions = sdkInstance.renderCamera.secondCall.args[2] as IncodeCameraOptions;
    expect(backOptions.token).to.deep.equal({ token: sessionToken });
    await backOptions.onSuccess();

    expect(sdkInstance.processId).to.have.been.calledOnceWithExactly({
      token: sessionToken,
    });
    expect(navigate).to.have.been.calledOnceWithExactly(updateUrl);
  });

  it('captures a passport using sessionToken, processes ID, and redirects to updateUrl', async () => {
    const { cameraContainer } = buildPage(sessionToken, 'passport');
    const { onBoarding, sdkInstance } = createMockOnBoarding();
    const navigate = sinon.stub();

    await initialize({ onBoarding, navigate });

    expect(sdkInstance.renderCamera).to.have.been.calledOnce();
    expect(sdkInstance.renderCamera.firstCall.args[0]).to.equal('passport');
    expect(sdkInstance.renderCamera.firstCall.args[1]).to.equal(cameraContainer);

    const passportOptions = sdkInstance.renderCamera.firstCall.args[2] as IncodeCameraOptions;
    expect(passportOptions.token).to.deep.equal({ token: sessionToken });
    await passportOptions.onSuccess();

    expect(sdkInstance.renderCamera).to.have.been.calledOnce();
    expect(sdkInstance.processId).to.have.been.calledOnceWithExactly({
      token: sessionToken,
    });
    expect(navigate).to.have.been.calledOnceWithExactly(updateUrl);
  });

  it('is a no-op when required DOM elements, sessionToken, or OnBoarding SDK are not present', async () => {
    buildPage('');
    const { onBoarding, sdkInstance } = createMockOnBoarding();
    const navigate = sinon.stub();

    await initialize({ onBoarding, navigate });

    expect(sdkInstance.renderCamera).not.to.have.been.called();
    expect(navigate).not.to.have.been.called();
  });
});
