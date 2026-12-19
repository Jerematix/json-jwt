module JSON
  class JWK < ActiveSupport::HashWithIndifferentAccess
    class UnknownAlgorithm < JWT::Exception; end

    # ML-DSA (FIPS 204) in JOSE, RFC 9964: object identifiers and public key sizes in bytes.
    ML_DSA_OIDS = {
      'ML-DSA-44' => '2.16.840.1.101.3.4.3.17',
      'ML-DSA-65' => '2.16.840.1.101.3.4.3.18',
      'ML-DSA-87' => '2.16.840.1.101.3.4.3.19'
    }.freeze
    ML_DSA_PUBLIC_KEY_BYTES = {
      'ML-DSA-44' => 1312,
      'ML-DSA-65' => 1952,
      'ML-DSA-87' => 2592
    }.freeze
    ML_DSA_SEED_BYTES = 32

    class << self
      # The ML-DSA algorithm of an OpenSSL key, or nil for any other key.
      def ml_dsa_algorithm(key)
        oid = OpenSSL::ASN1.decode(key.public_to_der).value.first.value.first.oid
        ML_DSA_OIDS.key oid
      rescue OpenSSL::ASN1::ASN1Error, OpenSSL::PKey::PKeyError, NoMethodError
        nil
      end
    end

    def initialize(params = {}, ex_params = {})
      case params
      when OpenSSL::PKey::RSA, OpenSSL::PKey::EC
        super params.to_jwk(ex_params)
      when OpenSSL::PKey::PKey
        raise UnknownAlgorithm.new('Unknown Key Type')
      when String
        super(
          k: params,
          kty: :oct
        )
        merge! ex_params
      else
        super params
        merge! ex_params
      end
      calculate_default_kid if self[:kid].blank?
    end

    def content_type
      'application/jwk+json'
    end

    def thumbprint(digest = OpenSSL::Digest::SHA256.new)
      digest = case digest
      when OpenSSL::Digest
        digest
      when String, Symbol
        OpenSSL::Digest.new digest.to_s
      else
        raise UnknownAlgorithm.new('Unknown Digest Algorithm')
      end
      Base64.urlsafe_encode64 digest.digest(normalize.to_json), padding: false
    end

    def to_key
      case
      when rsa?
        to_rsa_key
      when ec?
        to_ec_key
      when oct?
        self[:k]
      when akp?
        to_akp_key
      else
        raise UnknownAlgorithm.new('Unknown Key Type')
      end
    end

    def rsa?
      self[:kty]&.to_sym == :RSA
    end

    def ec?
      self[:kty]&.to_sym == :EC
    end

    def oct?
      self[:kty]&.to_sym == :oct
    end

    def akp?
      self[:kty]&.to_sym == :AKP
    end

    def normalize
      case
      when rsa?
        {
          e:   self[:e],
          kty: self[:kty],
          n:   self[:n]
        }
      when ec?
        {
          crv: self[:crv],
          kty: self[:kty],
          x:   self[:x],
          y:   self[:y]
        }
      when oct?
        {
          k:   self[:k],
          kty: self[:kty]
        }
      when akp?
        {
          alg: self[:alg],
          kty: self[:kty],
          pub: self[:pub]
        }
      else
        raise UnknownAlgorithm.new('Unknown Key Type')
      end
    end

    private

    def calculate_default_kid
      self[:kid] = thumbprint
    rescue
      # ignore
    end

    def to_rsa_key
      e, n, d, p, q, dp, dq, qi = [:e, :n, :d, :p, :q, :dp, :dq, :qi].collect do |key|
        if self[key]
          OpenSSL::BN.new Base64.urlsafe_decode64(self[key]), 2
        end
      end

      # Public key
      data_sequence = OpenSSL::ASN1::Sequence([
        OpenSSL::ASN1::Integer(n),
        OpenSSL::ASN1::Integer(e),
      ])

      if d && p && q && dp && dq && qi
        data_sequence = OpenSSL::ASN1::Sequence([
          OpenSSL::ASN1::Integer(0),
          OpenSSL::ASN1::Integer(n),
          OpenSSL::ASN1::Integer(e),
          OpenSSL::ASN1::Integer(d),
          OpenSSL::ASN1::Integer(p),
          OpenSSL::ASN1::Integer(q),
          OpenSSL::ASN1::Integer(dp),
          OpenSSL::ASN1::Integer(dq),
          OpenSSL::ASN1::Integer(qi),
        ])
      end

      asn1 = OpenSSL::ASN1::Sequence(data_sequence)
      OpenSSL::PKey::RSA.new(asn1.to_der)
    end

    # RFC 9964: "pub" is the raw public key, "priv" the 32-byte seed.
    def to_akp_key
      alg = self[:alg].to_s
      oid = ML_DSA_OIDS[alg] or raise UnknownAlgorithm.new('Unknown AKP Algorithm')
      algorithm = OpenSSL::ASN1::Sequence([OpenSSL::ASN1::ObjectId(oid)])

      if self[:priv]
        seed = Base64.urlsafe_decode64(self[:priv])
        raise UnknownAlgorithm.new("Invalid #{alg} Seed") unless seed.bytesize == ML_DSA_SEED_BYTES
        der = OpenSSL::ASN1::Sequence([
          OpenSSL::ASN1::Integer(0),
          algorithm,
          OpenSSL::ASN1::OctetString(OpenSSL::ASN1::ASN1Data.new(seed, 0, :CONTEXT_SPECIFIC).to_der)
        ]).to_der
      else
        pub = Base64.urlsafe_decode64(self[:pub].to_s)
        raise UnknownAlgorithm.new("Invalid #{alg} Public Key") unless pub.bytesize == ML_DSA_PUBLIC_KEY_BYTES[alg]
        der = OpenSSL::ASN1::Sequence([algorithm, OpenSSL::ASN1::BitString(pub)]).to_der
      end

      OpenSSL::PKey.read der
    rescue ArgumentError, OpenSSL::PKey::PKeyError => e
      raise UnknownAlgorithm.new("Unusable #{alg} Key: #{e.message}")
    end

    def to_ec_key
      curve_name = case self[:crv]&.to_sym
      when :'P-256'
        'prime256v1'
      when :'P-384'
        'secp384r1'
      when :'P-521'
        'secp521r1'
      when :secp256k1
        'secp256k1'
      else
        raise UnknownAlgorithm.new('Unknown EC Curve')
      end
      x, y, d = [:x, :y, :d].collect do |key|
        if self[key]
          Base64.urlsafe_decode64(self[key])
        end
      end

      point = OpenSSL::PKey::EC::Point.new(
        OpenSSL::PKey::EC::Group.new(curve_name),
        OpenSSL::BN.new(['04' + x.unpack('H*').first + y.unpack('H*').first].pack('H*'), 2)
      )

      # Public key
      data_sequence = OpenSSL::ASN1::Sequence([
        OpenSSL::ASN1::Sequence([
          OpenSSL::ASN1::ObjectId("id-ecPublicKey"),
          OpenSSL::ASN1::ObjectId(curve_name)
        ]),
        OpenSSL::ASN1::BitString(point.to_octet_string(:uncompressed))
      ])

      if d
        # Private key
        data_sequence = OpenSSL::ASN1::Sequence([
          OpenSSL::ASN1::Integer(1),
          OpenSSL::ASN1::OctetString(OpenSSL::BN.new(d, 2).to_s(2)),
          OpenSSL::ASN1::ObjectId(curve_name, 0, :EXPLICIT),
          OpenSSL::ASN1::BitString(point.to_octet_string(:uncompressed), 1, :EXPLICIT)
        ])
      end

      OpenSSL::PKey::EC.new(data_sequence.to_der)
    end
  end
end
