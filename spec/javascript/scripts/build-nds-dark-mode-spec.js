import { darkModeCss } from '../../../scripts/build-nds-dark-mode.mjs';

describe('build-nds-dark-mode', () => {
  const dark = (source) => darkModeCss(source).css;
  const extra = dark('').replace(/^\s+/, '');

  it('maps each color by the role it plays', () => {
    const css = dark('.a{color:#fff;background-color:#fff;border:1px solid #001c481a}');

    expect(css).to.include('html.dark-mode .a{');
    expect(css).to.include('color:#fff;');
    expect(css).to.include('background-color:#121212');
    expect(css).to.match(/border:1px solid #6e6e7480/);
  });

  it('turns the navy primary button face into IRS blue and its text into white', () => {
    const css = dark('.btn{color:#001c48;background:#001c48}');

    expect(css).to.include('color:#fff');
    expect(css).to.include('background:#0071bc');
  });

  it('copies color properties without a color, so later light rules still apply', () => {
    const css = dark(
      '.a{border:1px solid #001c4880}.a.b{border-width:0;box-shadow:none;color:inherit}',
    );

    expect(css).to.include('html.dark-mode .a.b{');
    expect(css).to.match(/border-width:0/);
    expect(css).to.match(/box-shadow:none/);
    expect(css).to.match(/color:inherit/);
  });

  it('drops declarations and rules that set no color property', () => {
    const css = dark('.a{padding:4px;display:flex}.b{margin:0;color:#000c1f}');

    expect(css).not.to.include('.a');
    expect(css).not.to.include('padding');
    expect(css).to.include('html.dark-mode .b{color:#fff}');
  });

  it('turns a lifting shadow into a hairline ring', () => {
    const css = dark('.card{box-shadow:0 4px 12px #010e2414}');

    expect(css).to.include('box-shadow:0 0 0 1px #6e6e7480');
  });

  it('keeps media queries and !important', () => {
    const css = dark('@media (min-width:640px){.a{color:#0066c5!important}}');

    expect(css).to.equal(
      `@media (width>=640px){html.dark-mode .a{color:#81c5f8!important}}${extra}`,
    );
  });

  it('prefixes :root and html selectors without a descendant combinator', () => {
    const css = dark(':root{--rule-color:#001c481a}html{background:#fff}');

    expect(css).to.match(/^html\.dark-mode\{--rule-color:#6e6e7480;background:#121212\}/);
  });

  it('leaves QR codes light so they still scan', () => {
    const css = dark('.nds-totp-setup__qrcode svg{color:#000;background-color:#fff}');

    expect(css).not.to.include('qrcode');
  });

  it('drops font faces and keyframes', () => {
    const css = dark('@font-face{font-family:x;src:url(x.woff2)}@keyframes k{to{color:red}}');

    expect(css).not.to.include('font-face');
    expect(css).not.to.include('keyframes');
  });

  it('reports colors that fell back to the formula', () => {
    const { unmapped } = darkModeCss('.a{color:#123456}');

    expect([...unmapped.keys()]).to.deep.equal(['text #123456']);
  });
});
