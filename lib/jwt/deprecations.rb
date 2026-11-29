# frozen_string_literal: true

module JWT
  # Prints deprecation warnings as set by `JWT.configuration.deprecation_warnings`.
  # @api private
  module Deprecations
    @warned = {}
    @mutex = Mutex.new

    class << self
      # @param message [String] the warning, printed with a `[DEPRECATION WARNING]` prefix.
      # @return [nil]
      def warning(message)
        case JWT.configuration.deprecation_warnings
        when :warn then emit(message)
        when :once then emit(message) if first_time?(message)
        end
        nil
      end

      private

      def emit(message)
        Kernel.warn("[DEPRECATION WARNING] #{message}")
      end

      def first_time?(message)
        @mutex.synchronize do
          next false if @warned.key?(message)

          @warned[message] = true
        end
      end
    end
  end
end
