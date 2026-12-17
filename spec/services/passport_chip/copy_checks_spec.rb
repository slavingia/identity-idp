require 'rails_helper'

RSpec.describe PassportChip::CopyChecks do
  subject(:checks) { described_class.new(offered:, reported:, accept_none:) }

  let(:offered) { [] }
  let(:reported) { [] }
  let(:accept_none) { false }
  let(:signature_valid) { true }
  let(:failure) { checks.failure { signature_valid } }

  it 'names the entries the app may send' do
    expect(described_class::METHODS.keys).to eq(
      ['Active Authentication', 'Chip Authentication', 'Chip Authentication mapping'],
    )
  end

  context 'when the chip offers nothing and the app reports nothing' do
    it 'refuses by default' do
      expect(failure).to eq(:copy_check_unavailable)
      expect(checks.label).to eq('none')
    end

    context 'when configuration accepts such a chip' do
      let(:accept_none) { true }

      it 'accepts' do
        expect(failure).to be_nil
        expect(checks.label).to eq('none')
      end
    end
  end

  context 'when the chip offers Active Authentication' do
    let(:offered) { [:active_authentication] }

    it 'accepts a valid signature' do
      expect(failure).to be_nil
      expect(checks.label).to eq('active_authentication')
    end

    context 'when the app could not check the signature itself and says so' do
      let(:reported) { [{ method: 'Active Authentication', ok: false }] }

      it 'judges the signature and ignores the app' do
        expect(failure).to be_nil
      end
    end

    context 'when the signature does not verify' do
      let(:signature_valid) { false }
      let(:reported) { [{ method: 'Active Authentication', ok: true }] }

      it 'refuses whatever the app says' do
        expect(failure).to eq(:active_authentication)
      end
    end
  end

  context 'when the chip offers Chip Authentication' do
    let(:offered) { [:chip_authentication] }

    context 'and the app says it passed' do
      let(:reported) { [{ method: 'Chip Authentication', ok: true }] }

      it 'accepts' do
        expect(failure).to be_nil
        expect(checks.label).to eq('chip_authentication')
      end
    end

    context 'and the app says the mapping passed instead' do
      let(:reported) { [{ method: 'Chip Authentication mapping', ok: true }] }

      it 'accepts and records both' do
        expect(failure).to be_nil
        expect(checks.label).to eq('chip_authentication+chip_authentication_mapping')
      end
    end

    context 'and the app says it failed' do
      let(:reported) { [{ method: 'Chip Authentication', ok: false }] }

      it 'refuses' do
        expect(failure).to eq(:clone_check)
      end
    end

    context 'and the app reports nothing' do
      it 'refuses' do
        expect(failure).to eq(:clone_check)
      end
    end

    context 'and the app reports only Active Authentication' do
      let(:reported) { [{ method: 'Active Authentication', ok: true }] }

      it 'refuses, because that is not the check the chip offers' do
        expect(failure).to eq(:clone_check)
      end
    end
  end

  context 'when nothing signed shows a check and the app says the mapping passed' do
    let(:reported) { [{ method: 'Chip Authentication mapping', ok: true }] }

    it 'accepts on the attested app\'s word and records it distinctly' do
      expect(failure).to be_nil
      expect(checks.label).to eq('chip_authentication_mapping')
    end
  end

  context 'when the app says the mapping failed' do
    let(:offered) { [:active_authentication] }
    let(:reported) { [{ method: 'Chip Authentication mapping', ok: false }] }

    it 'refuses even with a valid signature' do
      expect(failure).to eq(:clone_check)
    end
  end

  context 'when ok is anything other than true' do
    let(:offered) { [:chip_authentication] }
    let(:reported) { [{ method: 'Chip Authentication', ok: 'true' }] }

    it 'refuses' do
      expect(failure).to eq(:clone_check)
    end
  end

  context 'with entries it does not know or cannot read' do
    let(:accept_none) { true }
    let(:reported) { [{ method: 'Something else', ok: false }, 'text', nil] }

    it 'ignores them' do
      expect(failure).to be_nil
    end
  end
end
