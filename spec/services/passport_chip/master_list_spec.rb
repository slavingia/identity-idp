require 'rails_helper'

RSpec.describe PassportChip::MasterList do
  include PassportChipHelper

  let(:now) { Time.zone.now }
  let(:key) { ->(curve = 'prime256v1') { OpenSSL::PKey::EC.generate(curve) } }
  let(:publisher_key) { key.call }
  let(:publisher) { passport_certificate(subject: '/C=PB/CN=Publisher CSCA', key: publisher_key) }
  let(:signer_key) { key.call }
  let(:signer) do
    passport_certificate(
      subject: '/C=PB/CN=Master List Signer', key: signer_key,
      issuer_key: publisher_key, issuer: publisher
    )
  end
  let(:utopia_key) { key.call }
  let(:utopia) { passport_certificate(subject: '/C=UT/CN=Utopia CSCA', key: utopia_key) }
  let(:listed) { [publisher, utopia] }
  let(:encoded) do
    passport_master_list(
      certificates: listed, signer_key:, signer_certificate: signer, included: [publisher],
    )
  end

  describe '#verify' do
    it 'reads the certificates of a list whose signer the publisher issued' do
      list = described_class.new(encoded).verify(signer_roots: [publisher], time: now)

      expect(list.certificates.map(&:to_der)).to eq(listed.map(&:to_der))
      expect(list.signer_certificate.to_der).to eq(signer.to_der)
    end

    it 'refuses a list whose signer another authority issued' do
      other = passport_certificate(subject: '/C=PB/CN=Publisher CSCA', key: key.call)

      expect { described_class.new(encoded).verify(signer_roots: [other], time: now) }
        .to raise_error(PassportChip::Error) { |error| expect(error.reason).to eq(:untrusted) }
    end

    it 'refuses a list changed after it was signed' do
      position = encoded.index(utopia.to_der) + utopia.to_der.bytesize - 3
      changed = encoded.dup
      changed.setbyte(position, changed.getbyte(position) ^ 1)

      expect { described_class.new(changed).verify(signer_roots: [publisher], time: now) }
        .to raise_error(PassportChip::Error) { |error| expect(error.reason).to eq(:signature) }
    end

    it 'refuses a list whose signer has expired' do
      expect do
        described_class.new(encoded).verify(signer_roots: [publisher], time: 2.years.from_now)
      end.to raise_error(PassportChip::Error) do |error|
        expect(error.reason).to eq(:expired_certificate)
      end
    end

    it 'refuses a document security object' do
      sod = passport_security_object(
        data_groups: { 1 => passport_data_group_1 }, signer_key:, signer_certificate: signer,
      )

      expect { described_class.new(sod) }.to raise_error(PassportChip::Error)
    end
  end

  describe '.from_ldif' do
    it 'finds each list in a directory export, across folded lines' do
      folded = Base64.strict_encode64(encoded).scan(/.{1,60}/).join("\n ")
      ldif = <<~LDIF
        dn: cn=CN\\=Master List Signer,o=ml,c=PB,dc=data,dc=download,dc=pkd,dc=icao,dc=int
        objectClass: pkdMasterList
        pkdMasterListContent:: #{folded}
        cn: Master List Signer

      LDIF

      expect(described_class.from_ldif(ldif)).to eq([encoded])
    end
  end

  describe PassportChip::MasterListStore do
    let(:old_key) { key.call }
    let(:old_root) do
      passport_certificate(
        subject: '/C=AT/CN=Atlantis CSCA 1', key: old_key, not_before: 12.years.ago,
        not_after: old_root_expires
      )
    end
    let(:old_root_expires) { 1.year.from_now }
    let(:new_key) { key.call }
    let(:link) do
      passport_certificate(
        subject: '/C=AT/CN=Atlantis CSCA 2', key: new_key, issuer_key: old_key, issuer: old_root,
      )
    end
    let(:expired) do
      passport_certificate(
        subject: '/C=EX/CN=Expired CSCA', key: key.call, not_before: 12.years.ago,
        not_after: 1.day.ago
      )
    end
    let(:orphan_link) do
      unknown = passport_certificate(subject: '/C=OR/CN=Unknown CSCA 1', key: key.call)
      passport_certificate(
        subject: '/C=OR/CN=Orphan CSCA 2', key: key.call, issuer_key: unknown.public_key,
        issuer: unknown
      )
    end
    let(:listed) { [publisher, utopia, old_root, link, expired] }
    let(:lists) { [encoded] }

    subject(:store) do
      described_class.new(lists:, signer_roots: [publisher.to_pem], time: now)
    end

    it 'keeps current self-signed certificates and link certificates an earlier key signed' do
      expect(store.certificates.map { |one| one.subject.to_s }).to contain_exactly(
        '/C=PB/CN=Publisher CSCA', '/C=UT/CN=Utopia CSCA',
        '/C=AT/CN=Atlantis CSCA 1', '/C=AT/CN=Atlantis CSCA 2'
      )
      expect(store.summary.to_h).to include(lists_used: 1, kept: 4, expired: 1, unverified: 0)
    end

    it 'makes a trust store that accepts a document signer under the linked key' do
      document_signer = passport_certificate(
        subject: '/C=AT/CN=Document Signer', key: key.call, issuer_key: new_key, issuer: link,
      )
      trust_store = PassportChip::TrustStore.new(certificates: store.certificates.map(&:to_pem))

      expect(trust_store.verify(document_signer, time: now).issuer.subject.to_s)
        .to eq('/C=AT/CN=Atlantis CSCA 2')
    end

    context 'when the earlier certificate has expired' do
      let(:old_root_expires) { 1.day.ago }

      it 'still follows the link from it, and drops the expired certificate itself' do
        subjects = store.certificates.map { |one| one.subject.to_s }

        expect(subjects).to include('/C=AT/CN=Atlantis CSCA 2')
        expect(subjects).not_to include('/C=AT/CN=Atlantis CSCA 1')
      end
    end

    context 'with a link certificate whose earlier certificate is not in any list' do
      let(:listed) { [publisher, orphan_link] }

      it 'does not keep it' do
        expect(store.certificates.map { |one| one.subject.to_s })
          .to eq(['/C=PB/CN=Publisher CSCA'])
        expect(store.summary.unverified).to eq(1)
      end
    end

    context 'with a list signed under an authority that is not configured' do
      let(:rogue_key) { key.call }
      let(:rogue) { passport_certificate(subject: '/C=RG/CN=Rogue CSCA', key: rogue_key) }
      let(:rogue_list) do
        passport_master_list(
          certificates: [rogue], signer_key: rogue_key, signer_certificate: rogue,
        )
      end
      let(:lists) { [encoded, rogue_list, 'not a list'] }

      it 'uses none of its certificates and says why' do
        expect(store.certificates.map { |one| one.subject.to_s })
          .not_to include('/C=RG/CN=Rogue CSCA')
        expect(store.summary.lists_used).to eq(1)
        expect(store.summary.lists_refused).to eq(1 => :untrusted, 2 => :malformed)
      end
    end

    it 'writes one PEM file that the configured trust store reads' do
      Tempfile.create('csca-bundle') do |file|
        file.write(store.to_pem)
        file.flush
        allow(IdentityConfig.store).to receive_messages(
          passport_chip_csca_bundle_path: file.path,
          passport_chip_csca_certificates: [],
          passport_chip_revocation_lists: [],
        )
        document_signer = passport_certificate(
          subject: '/C=UT/CN=Document Signer', key: key.call, issuer_key: utopia_key,
          issuer: utopia
        )

        expect(PassportChip::TrustStore.bundled.size).to eq(4)
        verification = PassportChip::TrustStore.configured.verify(document_signer, time: now)
        expect(verification.issuer.subject.to_s).to eq('/C=UT/CN=Utopia CSCA')
      end
    end

    it 'stops using a file that is older than the configured age' do
      Tempfile.create('csca-bundle') do |file|
        file.write(store.to_pem)
        file.flush
        File.utime(40.days.ago.to_time, 40.days.ago.to_time, file.path)
        allow(IdentityConfig.store).to receive_messages(
          passport_chip_csca_bundle_path: file.path,
          passport_chip_csca_bundle_max_age_days: 0,
        )

        expect(PassportChip::TrustStore.bundle_age_days).to eq(40)
        expect(PassportChip::TrustStore.bundle_stale?).to eq(false)
        expect(PassportChip::TrustStore.bundled.size).to eq(4)

        allow(IdentityConfig.store).to receive(:passport_chip_csca_bundle_max_age_days)
          .and_return(30)

        expect(PassportChip::TrustStore.bundle_stale?).to eq(true)
        expect(PassportChip::TrustStore.bundled).to eq([])
      end
    end
  end
end
