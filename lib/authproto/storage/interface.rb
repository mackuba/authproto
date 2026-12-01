# frozen_string_literal: true

require_relative '../errors'

module AuthProto

  #
  # Storage contracts and optional memory, Redis and SQLite adapters for OAuth state.
  #

  module Storage

    autoload :Memory, File.expand_path('memory', __dir__)
    autoload :Redis, File.expand_path('redis', __dir__)
    autoload :SQLite, File.expand_path('sqlite', __dir__)

    # Base error class for storage operations
    class StorageError < AuthProto::Error; end

    # Error for lock-related operations
    class LockError < StorageError; end

    #
    # Base storage interface that all implementations must conform to
    #

    class Interface

      # Stores a string, optionally with an expiry, or deletes the key when given nil.
      # Implementations must validate keys, values and TTLs. Strings are stored by value.
      #
      # @param key [String] nonempty key beginning with `atproto:`
      # @param value [String, nil] string to store, including empty strings, or nil to delete the key
      # @param ttl [Integer, nil] positive lifetime in seconds, or `nil` for no expiry
      # @return [Boolean] whether the operation succeeded, including deletion of an absent key
      # @raise [StorageError] if validation or storage fails
      # @raise [NotImplementedError] unless overridden by a storage adapter
      #
      def set(key, value, ttl: nil)
        raise NotImplementedError
      end

      # Reads an unexpired value.
      #
      # @param key [String] nonempty key beginning with `atproto:`
      # @return [String, nil] stored value, or `nil` if missing/expired
      # @raise [StorageError] if validation or storage fails
      # @raise [NotImplementedError] unless overridden by a storage adapter
      #
      def get(key)
        raise NotImplementedError
      end

      # Deletes a stored value.
      #
      # @param key [String] nonempty key beginning with `atproto:`
      # @return [Boolean] backend deletion status; see adapter-specific semantics
      # @raise [StorageError] if validation or storage fails
      # @raise [NotImplementedError] unless overridden by a storage adapter
      #
      def delete(key)
        raise NotImplementedError
      end

      # Checks whether an unexpired key exists.
      #
      # @param key [String] nonempty key beginning with `atproto:`
      # @return [Boolean] whether the key exists
      # @raise [StorageError] if validation or storage fails
      # @raise [NotImplementedError] unless overridden by a storage adapter
      #
      def exists?(key)
        raise NotImplementedError
      end

      # Runs a block while holding a lock that expires after the requested TTL.
      #
      # A lock is not renewed automatically; choose a TTL longer than the protected work.
      #
      # @param key [String] nonempty lock key beginning with `atproto:`
      # @param ttl [Integer] positive lock lifetime in seconds
      # @yield block to run after acquiring the lock
      # @yieldreturn [Object] result to return to the caller
      # @return [Object] block result
      # @raise [LockError] if the lock cannot be acquired
      # @raise [StorageError] if validation or backend operations fail
      # @raise [ArgumentError] if no block is supplied
      # @raise [NotImplementedError] unless overridden by a storage adapter
      #
      def with_lock(key, ttl: 30)
        raise NotImplementedError
      end

      # Removes physically stored expired records when supported by the backend.
      # Backends that expire records automatically may leave this method as a no-op.
      #
      # @return [void]
      # @raise [StorageError] if cleanup fails
      #
      def cleanup_expired_records
      end


      protected

      # Validates that a storage key is nonempty and begins with `atproto:`.
      #
      # @param key [String] value to validate
      # @return [void]
      # @raise [StorageError] if the value is invalid
      #
      def validate_key(key)
        raise StorageError, "Key cannot be nil" if key.nil?
        raise StorageError, "Key must be a string" unless key.is_a?(String)
        raise StorageError, "Key cannot be empty" if key.empty?
        raise StorageError, "Invalid key format" unless key.start_with?("atproto:")
      end

      # Validates that a storage value is a string or nil.
      #
      # @param value [Object] value to validate
      # @return [void]
      # @raise [StorageError] if the value is invalid
      #
      def validate_value(value)
        raise StorageError, "Value must be a string or nil" unless value.nil? || value.is_a?(String)
      end

      # Validates that a TTL is `nil` or a positive integer.
      #
      # @param ttl [Integer, nil] value to validate
      # @return [void]
      # @raise [StorageError] if the value is invalid
      #
      def validate_ttl(ttl)
        return if ttl.nil?
        raise StorageError, "TTL must be a positive integer" unless ttl.is_a?(Integer) && ttl.positive?
      end
    end
  end
end
