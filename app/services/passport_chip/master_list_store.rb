# frozen_string_literal: true

module PassportChip
  # Builds the set of country signing certificates to trust from master lists.
  # A list is used only when its signature verifies and its signer chains to a
  # configured certificate of its publisher. From the lists that pass, a
  # certificate is kept when it is within its validity and is either signed by
  # itself or is a link certificate, in which a country's earlier key signs
  # its next one, whose earlier certificate is also kept.
  class MasterListStore
    Summary = Struct.new(
      :lists_used, :lists_refused, :kept, :expired, :unverified, keyword_init: true
    )

    attr_reader :certificates, :summary

    # @param [Array<String>] lists DER encoded master lists
    # @param [Array<String>] signer_roots PEM certificates of the lists' publishers
    def initialize(lists:, signer_roots:, time: Time.zone.now)
      @time = time
      roots = signer_roots.map { |pem| OpenSSL::X509::Certificate.new(pem) }
      refused = {}
      listed = lists.each_with_index.flat_map do |encoded, index|
        MasterList.new(encoded).verify(signer_roots: roots, time:).certificates
      rescue Error => err
        refused[index] = err.reason
        []
      end
      build(listed.uniq(&:to_der), lists.size - refused.size, refused)
    end

    def to_pem
      certificates.map(&:to_pem).join
    end

    private

    attr_reader :time

    def build(listed, used, refused)
      current, expired = listed.partition { |certificate| certificate.not_after >= time }
      roots, links = current.partition { |certificate| self_issued?(certificate) }
      kept = roots.select { |certificate| signed_by?(certificate, certificate) }
      kept += linked(links, kept + expired.select { |one| signed_by?(one, one) })
      @certificates = kept
      @summary = Summary.new(
        lists_used: used,
        lists_refused: refused,
        kept: kept.size,
        expired: expired.size,
        unverified: current.size - kept.size,
      )
    end

    # A link certificate is accepted when a certificate already accepted, or
    # an expired root from the same lists, signed it. Links can follow links.
    def linked(links, signers)
      accepted = []
      loop do
        found = (links - accepted).select do |link|
          (signers + accepted).any? { |signer| issued?(signer, link) }
        end
        return accepted if found.empty?
        accepted += found
      end
    end

    def self_issued?(certificate)
      certificate.subject.to_der == certificate.issuer.to_der
    end

    def issued?(signer, certificate)
      signer.subject.to_der == certificate.issuer.to_der && signed_by?(certificate, signer)
    end

    def signed_by?(certificate, signer)
      certificate.verify(PublicKey.from_certificate(signer))
    rescue OpenSSL::OpenSSLError, Error
      false
    end
  end
end
