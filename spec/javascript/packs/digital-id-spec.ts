import { isAvailable, supportedRequests } from '../../../app/javascript/packs/digital-id';

describe('digital-id', () => {
  const requests = [
    { protocol: 'org-iso-mdoc', data: {} },
    { protocol: 'openid4vp-v1-signed', data: {} },
  ];

  describe('isAvailable', () => {
    it('is false in a browser without the Digital Credentials API', () => {
      expect(isAvailable({})).to.be.false();
    });

    it('is true in a browser with the Digital Credentials API', () => {
      expect(isAvailable({ DigitalCredential: {} })).to.be.true();
    });
  });

  describe('supportedRequests', () => {
    it('is empty in a browser without the Digital Credentials API', () => {
      expect(supportedRequests(requests, {})).to.deep.equal([]);
    });

    it('keeps every request when the browser cannot say which protocols it allows', () => {
      expect(supportedRequests(requests, { DigitalCredential: {} })).to.deep.equal(requests);
    });

    it('keeps only the requests whose protocol the browser allows', () => {
      const DigitalCredential = {
        userAgentAllowsProtocol: (protocol: string) => protocol === 'openid4vp-v1-signed',
      };

      expect(supportedRequests(requests, { DigitalCredential })).to.deep.equal([requests[1]]);
    });

    it('is empty when the browser allows none of the protocols', () => {
      const DigitalCredential = { userAgentAllowsProtocol: () => false };

      expect(supportedRequests(requests, { DigitalCredential })).to.deep.equal([]);
    });
  });
});
