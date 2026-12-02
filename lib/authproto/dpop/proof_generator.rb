# frozen_string_literal: true

require 'base64'
require 'openssl'
require 'securerandom'
require 'uri'

require_relative '../dpop'
require_relative '../errors'
require_relative '../validated_uri'
require_relative 'key_set'

module AuthProto
  module DPoP

    #
    # @api private
    #
    # Generates DPoP proofs (JWT strings) for a given OAuth session, used for authenticating requests
    # made in the context of that session.
    #
    # A DPoP proof is generated using a {KeySet} which is generated for that session when it's first created
    # (and is persisted in storage between runs), and proves that the request is being made using a client
    # that has access to the private key in that key pair. The receiving servers verify that a session makes requests
    # with DPoP proofs generated using the same key pair for the duration of the session.
    #

    class ProofGenerator

      # Error raised on proof generation or validation issues
      class ProofError < AuthProto::Error; end

      # Creates and signs a fresh DPoP JWT for authenticating a request to the given URI using a specified keyset.
      #
      # The optional parameters include a nonce to use, and an access token to bind the proof to – for requests made
      # to the resource server once the OAuth authorization flow is completed. If a nonce is not passed, a proof will
      # be generated without one; servers will reject a request with such DPoP proof and will return a `use_dpop_nonce`
      # error response that includes a new nonce (this happens if either no previous nonce has been received yet, or
      # the previous nonce saved in the storage has expired).
      #
      # @param key_set [KeySet] private and public key belonging to the session that makes this request
      # @param method [String] HTTP method (may be lowercase)
      # @param uri [String, URI::HTTPS] absolute HTTPS URL to which the request is made
      # @param nonce [String, nil] server-provided nonce to include
      # @param access_token [String, nil] access token used in the request to bind the proof to
      #
      # @return [JOSE::SignedBinary] signed DPoP JWT in string form
      # @raise [ProofError] if the input validation or proof generation fails
      #
      def generate(key_set:, method:, uri:, nonce: nil, access_token: nil)
        raise ProofError, "invalid key_set type" unless key_set.is_a?(KeySet)

        validate_inputs(method, uri)

        header = build_header(key_set)
        payload = build_payload(
          method: method,
          uri: uri,
          nonce: nonce,
          access_token: access_token
        )

        key_set.sign_segments(header, payload)
      rescue StandardError => e
        raise ProofError, "Failed to generate proof: #{e.message}"
      end


      private

      def validate_inputs(method, uri)
        raise ProofError, "method is required" if method.nil? || method.empty?
        raise ProofError, "uri is required" if uri.nil? || uri == ''

        parsed_uri = ValidatedURI.new(uri)
        raise ProofError, "uri must use HTTPS" unless parsed_uri.scheme == 'https'
      rescue URI::InvalidURIError => e
        raise ProofError, "invalid uri: #{e.message}"
      end

      def build_header(key_set)
        {
          typ: 'dpop+jwt',
          alg: ALGORITHM,
          jwk: key_set.public_jwk
        }
      end

      def build_payload(method:, uri:, nonce: nil, access_token: nil)
        payload = {
          'jti' => SecureRandom.uuid,
          'htm' => method.upcase,
          'htu' => normalize_uri(uri),
          'iat' => Time.now.to_i
        }

        # Add the nonce if provided
        payload['nonce'] = nonce if nonce

        # Bind the proof to the access token if one is supplied
        payload['ath'] = generate_access_token_hash(access_token) unless access_token.nil?

        payload
      end

      def normalize_uri(uri)
        uri = URI(uri).dup

        # Remove default ports
        uri.port = nil if uri.scheme == 'https' && uri.port == 443

        uri.query = nil
        uri.fragment = nil

        uri.to_s
      end

      def generate_access_token_hash(access_token)
        digest = OpenSSL::Digest::SHA256.digest(access_token)
        Base64.urlsafe_encode64(digest, padding: false)
      end
    end
  end
end
