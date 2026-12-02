# frozen_string_literal: true

require 'uri'

require_relative '../configuration'
require_relative '../errors'
require_relative '../storage/key_builder'
require_relative '../validated_uri'

module AuthProto
  module DPoP

    #
    # @api private
    #
    # Manages DPoP nonces provided by the servers the client connects to, which are used to generate the DPoP proofs.
    #
    # Nonces are tracked separately for each server origin a given session is connecting to (e.g. a separate nonce
    # for the resource server and the authorization server, unless they are on the same origin). They are persisted
    # between requests in the configured storage.
    #

    class NonceManager

      # Regexp for checking the nonce value for invalid characters
      NONCE_REGEXP = /\A[\x21\x23-\x5B\x5D-\x7E]+\z/

      # Creates a nonce manager using the configured storage backend.
      #
      # @param ttl [Integer, nil] nonce lifetime in seconds, defaults to {Configuration#dpop_nonce_lifetime}
      #
      def initialize(ttl: nil)
        @ttl = ttl || AuthProto.configuration.dpop_nonce_lifetime
      end

      # Stores a nonce assigned to the given session and origin server of the specified URL,
      # replacing any previous value.
      #
      # @param nonce [String] server-provided nonce string
      # @param session_id [String] OAuth session identifier
      # @param url [String, URI::HTTPS] HTTPS URL for which the nonce was issued
      #
      # @raise [ArgumentError] if any of the inputs are invalid
      # @raise [Storage::StorageError] if saving the nonce fails
      #
      def update(nonce:, url:, session_id:)
        validate_session_id(session_id)
        validate_inputs(nonce, url)
        origin = normalize_url(url)

        key = Storage::KeyBuilder.nonce_key(session_id, origin)
        AuthProto.storage.set(key, nonce, ttl: @ttl)
      end

      # Looks up the most recent stored nonce for a given session and origin matching one in the requested URL.
      #
      # @param session_id [String] OAuth session identifier
      # @param url [String, URI::HTTPS] HTTPS URL to which the client wants to send a request
      #
      # @return [String, nil] the stored nonce, or `nil` when missing, expired or invalid
      # @raise [ArgumentError] if the session ID or URL is invalid
      # @raise [Storage::StorageError] if storage lookup fails
      #
      def get(url:, session_id:)
        validate_session_id(session_id)
        validate_url(url)
        origin = normalize_url(url)
        key = Storage::KeyBuilder.nonce_key(session_id, origin)

        nonce = AuthProto.storage.get(key)
        nonce if valid_nonce?(nonce)
      end

      # Clears the nonce stored for the given session and URL origin.
      #
      # @param session_id [String] OAuth session identifier
      # @param url [String, URI::HTTPS] HTTPS URL for whose origin the nonce should be cleared
      #
      # @return [Boolean] true if the entry was present and was deleted
      # @raise [ArgumentError] if the session ID or URL is invalid
      # @raise [Storage::StorageError] if deletion fails
      #
      def clear(url:, session_id:)
        validate_session_id(session_id)
        validate_url(url)
        origin = normalize_url(url)
        key = Storage::KeyBuilder.nonce_key(session_id, origin)
        AuthProto.storage.delete(key)
      end


      private

      def validate_session_id(session_id)
        return if session_id.is_a?(String) && !session_id.empty?

        raise ArgumentError, "session_id must be a nonempty string"
      end

      def normalize_url(url)
        uri = URI(url)
        port = uri.port
        port = nil if uri.scheme == 'https' && port == 443

        origin = "#{uri.scheme}://#{uri.host}"
        origin = "#{origin}:#{port}" if port
        origin
      end

      def validate_inputs(nonce, url)
        raise ArgumentError, "nonce must not be empty" if nonce.to_s == ''
        raise ArgumentError, "Invalid DPoP nonce" unless nonce.is_a?(String)
        raise ArgumentError, "Invalid characters in the DPoP nonce" unless valid_nonce?(nonce)

        validate_url(url)
      end

      def valid_nonce?(nonce)
        nonce.is_a?(String) && nonce.ascii_only? && NONCE_REGEXP.match?(nonce)
      end

      def validate_url(url)
        raise ArgumentError, "url is required" if url.nil? || url == ''

        uri = ValidatedURI.new(url)

        raise ArgumentError, "url must be HTTPS" unless uri.scheme == 'https'
      rescue URI::InvalidURIError => e
        raise ArgumentError, "invalid url: #{e.message}"
      end
    end
  end
end
