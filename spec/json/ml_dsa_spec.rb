require 'spec_helper'

describe 'ML-DSA (RFC 9964)' do
  def b64url(bytes)
    Base64.urlsafe_encode64 bytes, padding: false
  end

  def ml_dsa_supported?(alg)
    JSON::JWK.new(kty: :AKP, alg: alg, priv: b64url("\0" * 32)).to_key
    true
  rescue JSON::JWK::UnknownAlgorithm
    false
  end

  # RFC 9964, appendix A.1: example keys from an all-zero seed and their JWK thumbprints.
  let(:rfc_thumbprints) do
    {
      'ML-DSA-44' => 'T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o',
      'ML-DSA-65' => 'Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM',
      'ML-DSA-87' => 'tRn1JNIkgMsABVQBlXeDHxAIcclh-2IX0UdDEzPt5XU'
    }
  end
  let(:claims) { {iss: 'joe', exp: 1300819380} }

  def private_jwk(alg, seed = "\0" * 32, kid: nil)
    JSON::JWK.new({kty: :AKP, alg: alg, priv: b64url(seed), kid: kid}.compact)
  end

  def public_jwk(private_jwk, ex = {})
    key = private_jwk.to_key
    pub = OpenSSL::ASN1.decode(key.public_to_der).value.last.value
    JSON::JWK.new({kty: :AKP, alg: private_jwk[:alg], pub: b64url(pub)}.merge(ex))
  end

  %w(ML-DSA-44 ML-DSA-65 ML-DSA-87).each do |alg|
    context alg do
      before { skip "OpenSSL #{OpenSSL::OPENSSL_LIBRARY_VERSION} has no #{alg}" unless ml_dsa_supported?(alg) }

      let(:signer) { private_jwk alg, kid: 'pq' }
      let(:verifier) { public_jwk signer, kid: 'pq' }

      it 'derives the RFC 9964 example key' do
        expect(public_jwk(private_jwk(alg)).thumbprint).to eq rfc_thumbprints[alg]
        expect(JSON::JWK.new(public_jwk(private_jwk(alg)).except(:kid))[:kid]).to eq rfc_thumbprints[alg]
      end

      it 'signs and verifies with JWKs' do
        jws = JSON::JWT.new(claims).sign(signer, alg.to_sym)
        expect(jws.kid).to eq 'pq'
        decoded = JSON::JWT.decode jws.to_s, JSON::JWK::Set.new(verifier)
        expect(decoded[:iss]).to eq 'joe'
      end

      it 'autodetects the algorithm from an OpenSSL key' do
        jws = JSON::JWT.new(claims).sign(signer.to_key)
        expect(jws.alg).to eq alg.to_sym
        expect { JSON::JWT.decode jws.to_s, verifier.to_key }.not_to raise_error
      end

      it 'rejects a tampered payload' do
        header, _, signature = JSON::JWT.new(claims).sign(signer, alg.to_sym).to_s.split('.')
        tampered = [header, b64url(claims.merge(iss: 'eve').to_json), signature].join('.')
        expect { JSON::JWT.decode tampered, verifier }.to raise_error JSON::JWS::VerificationFailed
      end

      it 'rejects a signature by another key' do
        jws = JSON::JWT.new(claims).sign(private_jwk(alg, "\1" * 32, kid: 'pq'), alg.to_sym)
        expect { JSON::JWT.decode jws.to_s, verifier }.to raise_error JSON::JWS::VerificationFailed
      end

      it 'rejects a signature with a non-empty context string' do
        jws = JSON::JWS.new(JSON::JWT.new(claims))
        jws.alg = alg.to_sym
        jws.kid = 'pq'
        input = jws.send(:signature_base_string)
        signature = signer.to_key.sign(nil, input, 'context-string' => 'jose')
        expect do
          JSON::JWT.decode "#{input}.#{b64url signature}", verifier
        end.to raise_error JSON::JWS::VerificationFailed
      end

      it 'rejects an AKP key registered for another algorithm' do
        other = (%w(ML-DSA-44 ML-DSA-65 ML-DSA-87) - [alg]).first
        jws = JSON::JWT.new(claims).sign(signer, alg.to_sym)
        expect do
          JSON::JWT.decode jws.to_s, JSON::JWK::Set.new(verifier.merge(alg: other))
        end.to raise_error JSON::JWS::UnexpectedAlgorithm
      end

      it 'rejects an RSA key' do
        jws = JSON::JWT.new(claims).sign(signer, alg.to_sym)
        expect { JSON::JWT.decode jws.to_s, public_key }.to raise_error JSON::JWS::UnexpectedAlgorithm
        expect do
          JSON::JWT.decode jws.to_s, JSON::JWK::Set.new(JSON::JWK.new(public_key, kid: 'pq'))
        end.to raise_error JSON::JWS::UnexpectedAlgorithm
      end

      it 'raises KidNotFound for a kid the JWKS lacks' do
        jws = JSON::JWT.new(claims).sign(signer, alg.to_sym)
        expect do
          JSON::JWT.decode jws.to_s, JSON::JWK::Set.new(public_jwk(signer, kid: 'other'))
        end.to raise_error JSON::JWK::Set::KidNotFound
      end
    end
  end

  let(:akp_jwk) { JSON::JWK.new(kty: :AKP, alg: 'ML-DSA-65', pub: b64url("\0" * 1952), kid: 'pq') }

  it 'does not verify RS256 with an AKP key' do
    jws = JSON::JWT.new(claims).sign(JSON::JWK.new(private_key, kid: 'pq'), :RS256)
    expect do
      JSON::JWT.decode jws.to_s, JSON::JWK::Set.new(akp_jwk)
    end.to raise_error JSON::JWS::UnexpectedAlgorithm
  end

  it 'still rejects alg none' do
    jwt = JSON::JWT.new(claims)
    jwt.kid = 'pq'
    expect { JSON::JWT.decode jwt.to_s, JSON::JWK::Set.new(akp_jwk) }.to raise_error JSON::JWS::UnexpectedAlgorithm
  end

  it 'loads a JWKS with key types it does not know' do
    set = JSON::JWK::Set.new(keys: [akp_jwk, {kty: 'AKP', alg: 'SLH-DSA-SHA2-128s', pub: 'AAAA'}, {kty: 'QQQ'}])
    expect(set.size).to eq 3
    expect { set.at(1).to_key }.to raise_error JSON::JWK::UnknownAlgorithm
  end

  it 'rejects an AKP public key of the wrong size' do
    expect { akp_jwk.merge(pub: b64url("\0" * 1312)).to_key }.to raise_error JSON::JWK::UnknownAlgorithm
  end

  it 'rejects an AKP seed of the wrong size' do
    expect { private_jwk('ML-DSA-65', "\0" * 31).to_key }.to raise_error JSON::JWK::UnknownAlgorithm
  end
end
