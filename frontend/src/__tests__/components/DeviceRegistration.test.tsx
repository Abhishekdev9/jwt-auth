/**
 * DeviceRegistration Component Tests
 * 
 * Unit tests for the DeviceRegistration React component, testing user interactions,
 * state management, error handling, and integration with the AuthenticationService.
 */

import React from 'react';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import DeviceRegistration from '../../components/DeviceRegistration';
import { AuthenticationService, DeviceRegistrationResult, AuthenticationState } from '../../AuthenticationService';

// Mock the AuthenticationService
const mockAuthService: jest.Mocked<AuthenticationService> = {
  initialize: jest.fn(),
  shutdown: jest.fn(),
  getState: jest.fn(),
  registerDevice: jest.fn(),
  rotateDeviceKeys: jest.fn(),
  authenticate: jest.fn(),
  refreshToken: jest.fn(),
  logout: jest.fn(),
  makeAuthenticatedRequest: jest.fn(),
  isReady: jest.fn(),
  getDeviceId: jest.fn(),
  getJWTToken: jest.fn(),
  onStateChange: jest.fn(),
  onError: jest.fn()
};

// Mock state change callback
let mockStateChangeCallback: (state: AuthenticationState) => void = () => {};

// Setup mock implementations
beforeEach(() => {
  jest.clearAllMocks();
  
  // Mock onStateChange to capture the callback
  mockAuthService.onStateChange.mockImplementation((callback) => {
    mockStateChangeCallback = callback;
    return () => {}; // unsubscribe function
  });
  
  // Default state - not authenticated
  mockAuthService.getState.mockReturnValue({
    isAuthenticated: false,
    isInitialized: true,
    deviceId: null,
    hasValidKeypair: false,
    hasValidToken: false,
    lastError: null,
    tokenExpiresAt: null,
    keyRotationHistory: []
  });
});

describe('DeviceRegistration Component', () => {
  describe('Initial Render', () => {
    it('renders the component with initial state', () => {
      render(<DeviceRegistration authService={mockAuthService} />);
      
      expect(screen.getByText('Device Registration')).toBeInTheDocument();
      expect(screen.getByText(/Register this device to enable secure authentication/)).toBeInTheDocument();
      expect(screen.getByText('Ready to Register')).toBeInTheDocument();
      expect(screen.getByRole('button', { name: /Register This Device/i })).toBeInTheDocument();
    });

    it('displays registration benefits list', () => {
      render(<DeviceRegistration authService={mockAuthService} />);
      
      expect(screen.getByText(/Generate a unique cryptographic keypair/)).toBeInTheDocument();
      expect(screen.getByText(/Register the public key with the authentication server/)).toBeInTheDocument();
      expect(screen.getByText(/Receive a device ID and JWT token/)).toBeInTheDocument();
    });

    it('subscribes to auth service state changes', () => {
      render(<DeviceRegistration authService={mockAuthService} />);
      
      expect(mockAuthService.onStateChange).toHaveBeenCalledWith(expect.any(Function));
    });
  });

  describe('Already Registered State', () => {
    beforeEach(() => {
      mockAuthService.getState.mockReturnValue({
        isAuthenticated: true,
        isInitialized: true,
        deviceId: 'test-device-123',
        hasValidKeypair: true,
        hasValidToken: true,
        lastError: null,
        tokenExpiresAt: new Date(),
        keyRotationHistory: []
      });
    });

    it('shows already registered state when device is authenticated', () => {
      render(<DeviceRegistration authService={mockAuthService} />);
      
      expect(screen.getByText('Device Already Registered')).toBeInTheDocument();
      expect(screen.getByText(/test-device-123/)).toBeInTheDocument();
      expect(screen.getByRole('button', { name: /Rotate Keys/i })).toBeInTheDocument();
    });

    it('enables rotate keys button when keypair is valid', () => {
      render(<DeviceRegistration authService={mockAuthService} />);
      
      const rotateButton = screen.getByRole('button', { name: /Rotate Keys/i });
      expect(rotateButton).not.toBeDisabled();
    });

    it('disables rotate keys button when keypair is invalid', () => {
      mockAuthService.getState.mockReturnValue({
        isAuthenticated: true,
        isInitialized: true,
        deviceId: 'test-device-123',
        hasValidKeypair: false,
        hasValidToken: true,
        lastError: null,
        tokenExpiresAt: new Date(),
        keyRotationHistory: []
      });

      render(<DeviceRegistration authService={mockAuthService} />);
      
      const rotateButton = screen.getByRole('button', { name: /Rotate Keys/i });
      expect(rotateButton).toBeDisabled();
    });
  });

  describe('Device Registration Flow', () => {
    it('handles successful device registration', async () => {
      const mockResult: DeviceRegistrationResult = {
        deviceId: 'new-device-456',
        jwtToken: 'mock-jwt-token',
        publicKey: 'mock-public-key-data',
        registeredAt: new Date()
      };

      mockAuthService.registerDevice.mockResolvedValue(mockResult);

      const onSuccess = jest.fn();
      render(
        <DeviceRegistration 
          authService={mockAuthService} 
          onRegistrationSuccess={onSuccess}
        />
      );

      const registerButton = screen.getByRole('button', { name: /Register This Device/i });
      fireEvent.click(registerButton);

      // Should show progress steps
      await waitFor(() => {
        expect(screen.getByText(/Generating Keys/)).toBeInTheDocument();
      });

      await waitFor(() => {
        expect(screen.getByText(/Registering Device/)).toBeInTheDocument();
      });

      // Should show success state
      await waitFor(() => {
        expect(screen.getByText('Device Registered Successfully!')).toBeInTheDocument();
        expect(screen.getByText(mockResult.deviceId)).toBeInTheDocument();
      });

      expect(mockAuthService.registerDevice).toHaveBeenCalledTimes(1);
      expect(onSuccess).toHaveBeenCalledWith(mockResult);
    });

    it('handles registration failure', async () => {
      const mockError = new Error('Registration failed: Network error');
      mockAuthService.registerDevice.mockRejectedValue(mockError);

      const onError = jest.fn();
      render(
        <DeviceRegistration 
          authService={mockAuthService} 
          onRegistrationError={onError}
        />
      );

      const registerButton = screen.getByRole('button', { name: /Register This Device/i });
      fireEvent.click(registerButton);

      await waitFor(() => {
        expect(screen.getByText('Registration Failed')).toBeInTheDocument();
        expect(screen.getByText(mockError.message)).toBeInTheDocument();
      });

      expect(onError).toHaveBeenCalledWith(mockError);
    });

    it('disables register button during registration', async () => {
      // Make registerDevice hang to test loading state
      mockAuthService.registerDevice.mockImplementation(() => new Promise(() => {}));

      render(<DeviceRegistration authService={mockAuthService} />);

      const registerButton = screen.getByRole('button', { name: /Register This Device/i });
      fireEvent.click(registerButton);

      await waitFor(() => {
        expect(registerButton).toBeDisabled();
      });
    });

    it('shows progress indicator during registration', async () => {
      mockAuthService.registerDevice.mockImplementation(() => new Promise(() => {}));

      render(<DeviceRegistration authService={mockAuthService} />);

      const registerButton = screen.getByRole('button', { name: /Register This Device/i });
      fireEvent.click(registerButton);

      await waitFor(() => {
        expect(screen.getByRole('progressbar')).toBeInTheDocument();
      });
    });
  });

  describe('Error Handling', () => {
    it('shows try again button on error', async () => {
      mockAuthService.registerDevice.mockRejectedValue(new Error('Test error'));

      render(<DeviceRegistration authService={mockAuthService} />);

      const registerButton = screen.getByRole('button', { name: /Register This Device/i });
      fireEvent.click(registerButton);

      await waitFor(() => {
        expect(screen.getByText('Registration Failed')).toBeInTheDocument();
      });

      const tryAgainButton = screen.getByRole('button', { name: /Try Again/i });
      expect(tryAgainButton).toBeInTheDocument();
    });

    it('resets state when try again is clicked', async () => {
      mockAuthService.registerDevice.mockRejectedValue(new Error('Test error'));

      render(<DeviceRegistration authService={mockAuthService} />);

      // Trigger error
      const registerButton = screen.getByRole('button', { name: /Register This Device/i });
      fireEvent.click(registerButton);

      await waitFor(() => {
        expect(screen.getByText('Registration Failed')).toBeInTheDocument();
      });

      // Click try again
      const tryAgainButton = screen.getByRole('button', { name: /Try Again/i });
      fireEvent.click(tryAgainButton);

      // Should return to initial state
      expect(screen.getByText('Ready to Register')).toBeInTheDocument();
      expect(screen.queryByText('Registration Failed')).not.toBeInTheDocument();
    });
  });

  describe('Copy to Clipboard', () => {
    beforeEach(() => {
      // Mock clipboard API
      Object.assign(navigator, {
        clipboard: {
          writeText: jest.fn().mockResolvedValue(undefined)
        }
      });
    });

    it('copies device ID to clipboard', async () => {
      const mockResult: DeviceRegistrationResult = {
        deviceId: 'test-device-789',
        jwtToken: 'mock-jwt-token',
        publicKey: 'mock-public-key-data',
        registeredAt: new Date()
      };

      mockAuthService.registerDevice.mockResolvedValue(mockResult);

      render(<DeviceRegistration authService={mockAuthService} />);

      const registerButton = screen.getByRole('button', { name: /Register This Device/i });
      fireEvent.click(registerButton);

      await waitFor(() => {
        expect(screen.getByText('Device Registered Successfully!')).toBeInTheDocument();
      });

      const copyButtons = screen.getAllByTitle(/Copy/);
      fireEvent.click(copyButtons[0]); // First copy button (Device ID)

      expect(navigator.clipboard.writeText).toHaveBeenCalledWith(mockResult.deviceId);
    });

    it('copies public key to clipboard', async () => {
      const mockResult: DeviceRegistrationResult = {
        deviceId: 'test-device-789',
        jwtToken: 'mock-jwt-token',
        publicKey: 'mock-public-key-data-full',
        registeredAt: new Date()
      };

      mockAuthService.registerDevice.mockResolvedValue(mockResult);

      render(<DeviceRegistration authService={mockAuthService} />);

      const registerButton = screen.getByRole('button', { name: /Register This Device/i });
      fireEvent.click(registerButton);

      await waitFor(() => {
        expect(screen.getByText('Device Registered Successfully!')).toBeInTheDocument();
      });

      const copyButtons = screen.getAllByTitle(/Copy/);
      fireEvent.click(copyButtons[1]); // Second copy button (Public Key)

      expect(navigator.clipboard.writeText).toHaveBeenCalledWith(mockResult.publicKey);
    });
  });

  describe('Props and Configuration', () => {
    it('applies custom className', () => {
      const { container } = render(
        <DeviceRegistration 
          authService={mockAuthService} 
          className="custom-class"
        />
      );

      expect(container.firstChild).toHaveClass('device-registration', 'custom-class');
    });

    it('respects disabled prop', () => {
      render(
        <DeviceRegistration 
          authService={mockAuthService} 
          disabled={true}
        />
      );

      const registerButton = screen.getByRole('button', { name: /Register This Device/i });
      expect(registerButton).toBeDisabled();
    });

    it('does not start registration when disabled', () => {
      render(
        <DeviceRegistration 
          authService={mockAuthService} 
          disabled={true}
        />
      );

      const registerButton = screen.getByRole('button', { name: /Register This Device/i });
      fireEvent.click(registerButton);

      expect(mockAuthService.registerDevice).not.toHaveBeenCalled();
    });
  });

  describe('State Updates', () => {
    it('updates when auth state changes', () => {
      render(<DeviceRegistration authService={mockAuthService} />);

      // Initially not registered
      expect(screen.getByText('Ready to Register')).toBeInTheDocument();

      // Simulate state change to registered
      const newState: AuthenticationState = {
        isAuthenticated: true,
        isInitialized: true,
        deviceId: 'updated-device-id',
        hasValidKeypair: true,
        hasValidToken: true,
        lastError: null,
        tokenExpiresAt: new Date(),
        keyRotationHistory: []
      };

      mockStateChangeCallback(newState);

      // Should now show registered state
      expect(screen.getByText('Device Already Registered')).toBeInTheDocument();
      expect(screen.getByText(/updated-device-id/)).toBeInTheDocument();
    });
  });

  describe('Accessibility', () => {
    it('has proper ARIA attributes', () => {
      render(<DeviceRegistration authService={mockAuthService} />);

      const registerButton = screen.getByRole('button', { name: /Register This Device/i });
      expect(registerButton).toBeInTheDocument();
    });

    it('shows progress with proper ARIA attributes', async () => {
      mockAuthService.registerDevice.mockImplementation(() => new Promise(() => {}));

      render(<DeviceRegistration authService={mockAuthService} />);

      const registerButton = screen.getByRole('button', { name: /Register This Device/i });
      fireEvent.click(registerButton);

      await waitFor(() => {
        const progressBar = screen.getByRole('progressbar');
        expect(progressBar).toHaveAttribute('aria-valuenow');
        expect(progressBar).toHaveAttribute('aria-valuemin', '0');
        expect(progressBar).toHaveAttribute('aria-valuemax', '100');
      });
    });

    it('shows error with proper role', async () => {
      mockAuthService.registerDevice.mockRejectedValue(new Error('Test error'));

      render(<DeviceRegistration authService={mockAuthService} />);

      const registerButton = screen.getByRole('button', { name: /Register This Device/i });
      fireEvent.click(registerButton);

      await waitFor(() => {
        expect(screen.getByRole('alert')).toBeInTheDocument();
      });
    });
  });
});