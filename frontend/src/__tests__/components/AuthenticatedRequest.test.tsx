/**
 * AuthenticatedRequest Component Tests
 * 
 * Unit tests for the AuthenticatedRequest React component, testing request handling,
 * form interactions, response display, and integration with the AuthenticationService.
 */

import React from 'react';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import AuthenticatedRequest from '../../components/AuthenticatedRequest';
import { AuthenticationService, AuthenticationState } from '../../AuthenticationService';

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

// Mock Response object
const createMockResponse = (status: number, data: any, headers: Record<string, string> = {}) => {
  const mockHeaders = new Headers(headers);
  mockHeaders.set('content-type', 'application/json');
  
  return {
    status,
    statusText: status === 200 ? 'OK' : 'Error',
    headers: mockHeaders,
    json: jest.fn().mockResolvedValue(data),
    text: jest.fn().mockResolvedValue(JSON.stringify(data))
  } as unknown as Response;
};

beforeEach(() => {
  jest.clearAllMocks();
  
  // Mock onStateChange to capture the callback
  mockAuthService.onStateChange.mockImplementation((callback) => {
    mockStateChangeCallback = callback;
    return () => {}; // unsubscribe function
  });
  
  // Default state - authenticated and ready
  mockAuthService.getState.mockReturnValue({
    isAuthenticated: true,
    isInitialized: true,
    deviceId: 'test-device-123',
    hasValidKeypair: true,
    hasValidToken: true,
    lastError: null,
    tokenExpiresAt: new Date(Date.now() + 3600000), // 1 hour from now
    keyRotationHistory: []
  });
  
  mockAuthService.isReady.mockReturnValue(true);
});

describe('AuthenticatedRequest Component', () => {
  describe('Initial Render', () => {
    it('renders the component when authentication is ready', () => {
      render(<AuthenticatedRequest authService={mockAuthService} />);
      
      expect(screen.getByText('Authenticated Request Tester')).toBeInTheDocument();
      expect(screen.getByText(/Test authenticated API requests/)).toBeInTheDocument();
      expect(screen.getByText('Request Configuration')).toBeInTheDocument();
    });

    it('shows not ready state when authentication is not ready', () => {
      mockAuthService.isReady.mockReturnValue(false);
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

      render(<AuthenticatedRequest authService={mockAuthService} />);
      
      expect(screen.getByText('Authentication Not Ready')).toBeInTheDocument();
      expect(screen.getByText(/Please register your device first/)).toBeInTheDocument();
    });

    it('displays authentication status checklist when not ready', () => {
      mockAuthService.isReady.mockReturnValue(false);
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

      render(<AuthenticatedRequest authService={mockAuthService} />);
      
      expect(screen.getByText(/Initialized:/)).toBeInTheDocument();
      expect(screen.getByText(/Authenticated:/)).toBeInTheDocument();
      expect(screen.getByText(/Valid Keypair:/)).toBeInTheDocument();
      expect(screen.getByText(/Valid Token:/)).toBeInTheDocument();
    });
  });

  describe('Request Form', () => {
    it('renders form elements with default values', () => {
      render(<AuthenticatedRequest authService={mockAuthService} />);
      
      expect(screen.getByLabelText(/HTTP Method/)).toHaveValue('GET');
      expect(screen.getByLabelText(/URL Path/)).toHaveValue('/api/protected/test');
      expect(screen.getByLabelText(/Custom Headers/)).toHaveValue('{}');
      expect(screen.getByRole('button', { name: /Send Authenticated Request/i })).toBeInTheDocument();
    });

    it('shows request body field for non-GET methods', () => {
      render(<AuthenticatedRequest authService={mockAuthService} />);
      
      const methodSelect = screen.getByLabelText(/HTTP Method/);
      fireEvent.change(methodSelect, { target: { value: 'POST' } });
      
      expect(screen.getByLabelText(/Request Body/)).toBeInTheDocument();
    });

    it('hides request body field for GET method', () => {
      render(<AuthenticatedRequest authService={mockAuthService} />);
      
      const methodSelect = screen.getByLabelText(/HTTP Method/);
      fireEvent.change(methodSelect, { target: { value: 'POST' } });
      expect(screen.getByLabelText(/Request Body/)).toBeInTheDocument();
      
      fireEvent.change(methodSelect, { target: { value: 'GET' } });
      expect(screen.queryByLabelText(/Request Body/)).not.toBeInTheDocument();
    });

    it('updates form values when user types', () => {
      render(<AuthenticatedRequest authService={mockAuthService} />);
      
      const urlInput = screen.getByLabelText(/URL Path/);
      fireEvent.change(urlInput, { target: { value: '/api/custom/endpoint' } });
      
      expect(urlInput).toHaveValue('/api/custom/endpoint');
    });
  });

  describe('Request Execution', () => {
    it('makes authenticated request with correct parameters', async () => {
      const mockResponseData = { message: 'Success', data: { id: 1 } };
      const mockResponse = createMockResponse(200, mockResponseData);
      mockAuthService.makeAuthenticatedRequest.mockResolvedValue(mockResponse);

      render(<AuthenticatedRequest authService={mockAuthService} />);
      
      const sendButton = screen.getByRole('button', { name: /Send Authenticated Request/i });
      fireEvent.click(sendButton);

      await waitFor(() => {
        expect(mockAuthService.makeAuthenticatedRequest).toHaveBeenCalledWith(
          '/api/protected/test',
          {
            method: 'GET',
            headers: {},
            body: undefined
          }
        );
      });
    });

    it('shows progress steps during request', async () => {
      // Make request hang to test progress display
      mockAuthService.makeAuthenticatedRequest.mockImplementation(() => new Promise(() => {}));

      render(<AuthenticatedRequest authService={mockAuthService} />);
      
      const sendButton = screen.getByRole('button', { name: /Send Authenticated Request/i });
      fireEvent.click(sendButton);

      await waitFor(() => {
        expect(screen.getByText('Request Progress')).toBeInTheDocument();
        expect(screen.getByText(/Requesting Challenge/)).toBeInTheDocument();
      });
    });

    it('displays successful response', async () => {
      const mockResponseData = { message: 'Success', userId: 123 };
      const mockResponse = createMockResponse(200, mockResponseData);
      mockAuthService.makeAuthenticatedRequest.mockResolvedValue(mockResponse);

      render(<AuthenticatedRequest authService={mockAuthService} />);
      
      const sendButton = screen.getByRole('button', { name: /Send Authenticated Request/i });
      fireEvent.click(sendButton);

      await waitFor(() => {
        expect(screen.getByText(/Request Successful/)).toBeInTheDocument();
        expect(screen.getByText('200 OK')).toBeInTheDocument();
        expect(screen.getByText(/"message": "Success"/)).toBeInTheDocument();
      });
    });

    it('displays error response', async () => {
      const mockError = new Error('Request failed: 401 Unauthorized');
      mockAuthService.makeAuthenticatedRequest.mockRejectedValue(mockError);

      render(<AuthenticatedRequest authService={mockAuthService} />);
      
      const sendButton = screen.getByRole('button', { name: /Send Authenticated Request/i });
      fireEvent.click(sendButton);

      await waitFor(() => {
        expect(screen.getByText(/Request Failed/)).toBeInTheDocument();
        expect(screen.getByText(mockError.message)).toBeInTheDocument();
      });
    });

    it('handles POST request with body', async () => {
      const mockResponseData = { created: true, id: 456 };
      const mockResponse = createMockResponse(201, mockResponseData);
      mockAuthService.makeAuthenticatedRequest.mockResolvedValue(mockResponse);

      render(<AuthenticatedRequest authService={mockAuthService} />);
      
      // Change to POST method
      const methodSelect = screen.getByLabelText(/HTTP Method/);
      fireEvent.change(methodSelect, { target: { value: 'POST' } });
      
      // Set request body
      const bodyTextarea = screen.getByLabelText(/Request Body/);
      fireEvent.change(bodyTextarea, { target: { value: '{"name": "test"}' } });
      
      const sendButton = screen.getByRole('button', { name: /Send Authenticated Request/i });
      fireEvent.click(sendButton);

      await waitFor(() => {
        expect(mockAuthService.makeAuthenticatedRequest).toHaveBeenCalledWith(
          '/api/protected/test',
          {
            method: 'POST',
            headers: {},
            body: { name: 'test' }
          }
        );
      });
    });

    it('handles custom headers', async () => {
      const mockResponseData = { success: true };
      const mockResponse = createMockResponse(200, mockResponseData);
      mockAuthService.makeAuthenticatedRequest.mockResolvedValue(mockResponse);

      render(<AuthenticatedRequest authService={mockAuthService} />);
      
      // Set custom headers
      const headersTextarea = screen.getByLabelText(/Custom Headers/);
      fireEvent.change(headersTextarea, { target: { value: '{"X-Custom": "value"}' } });
      
      const sendButton = screen.getByRole('button', { name: /Send Authenticated Request/i });
      fireEvent.click(sendButton);

      await waitFor(() => {
        expect(mockAuthService.makeAuthenticatedRequest).toHaveBeenCalledWith(
          '/api/protected/test',
          {
            method: 'GET',
            headers: { 'X-Custom': 'value' },
            body: undefined
          }
        );
      });
    });
  });

  describe('Request History', () => {
    it('shows request history after making requests', async () => {
      const mockResponseData = { message: 'Success' };
      const mockResponse = createMockResponse(200, mockResponseData);
      mockAuthService.makeAuthenticatedRequest.mockResolvedValue(mockResponse);

      render(<AuthenticatedRequest authService={mockAuthService} />);
      
      const sendButton = screen.getByRole('button', { name: /Send Authenticated Request/i });
      fireEvent.click(sendButton);

      await waitFor(() => {
        expect(screen.getByText('Request History')).toBeInTheDocument();
        expect(screen.getByText('GET')).toBeInTheDocument();
        expect(screen.getByText('/api/protected/test')).toBeInTheDocument();
        expect(screen.getByText('200')).toBeInTheDocument();
      });
    });

    it('allows clicking history items to view details', async () => {
      const mockResponseData = { message: 'Success' };
      const mockResponse = createMockResponse(200, mockResponseData);
      mockAuthService.makeAuthenticatedRequest.mockResolvedValue(mockResponse);

      render(<AuthenticatedRequest authService={mockAuthService} />);
      
      const sendButton = screen.getByRole('button', { name: /Send Authenticated Request/i });
      fireEvent.click(sendButton);

      await waitFor(() => {
        expect(screen.getByText('Request History')).toBeInTheDocument();
      });

      // Click on history item
      const historyItem = screen.getByText('GET').closest('.authenticated-request__history-item');
      fireEvent.click(historyItem!);

      // Should show the request details again
      expect(screen.getByText(/Request Successful/)).toBeInTheDocument();
    });

    it('limits history to 10 items', async () => {
      const mockResponseData = { message: 'Success' };
      const mockResponse = createMockResponse(200, mockResponseData);
      mockAuthService.makeAuthenticatedRequest.mockResolvedValue(mockResponse);

      render(<AuthenticatedRequest authService={mockAuthService} />);
      
      const sendButton = screen.getByRole('button', { name: /Send Authenticated Request/i });
      
      // Make 12 requests
      for (let i = 0; i < 12; i++) {
        fireEvent.click(sendButton);
        await waitFor(() => {
          expect(screen.getByText(/Request Successful/)).toBeInTheDocument();
        });
      }

      // Should only show 10 history items (plus header)
      const historyItems = screen.getAllByText('GET');
      expect(historyItems.length).toBeLessThanOrEqual(10);
    });
  });

  describe('Error Handling', () => {
    it('handles JSON parsing errors in form inputs', async () => {
      const mockResponseData = { message: 'Success' };
      const mockResponse = createMockResponse(200, mockResponseData);
      mockAuthService.makeAuthenticatedRequest.mockResolvedValue(mockResponse);

      render(<AuthenticatedRequest authService={mockAuthService} />);
      
      // Set invalid JSON in headers
      const headersTextarea = screen.getByLabelText(/Custom Headers/);
      fireEvent.change(headersTextarea, { target: { value: 'invalid json' } });
      
      const sendButton = screen.getByRole('button', { name: /Send Authenticated Request/i });
      fireEvent.click(sendButton);

      // Should still make request with empty headers (fallback)
      await waitFor(() => {
        expect(mockAuthService.makeAuthenticatedRequest).toHaveBeenCalledWith(
          '/api/protected/test',
          {
            method: 'GET',
            headers: {},
            body: undefined
          }
        );
      });
    });

    it('disables send button when not ready', () => {
      mockAuthService.isReady.mockReturnValue(false);

      render(<AuthenticatedRequest authService={mockAuthService} />);
      
      const sendButton = screen.getByRole('button', { name: /Send Authenticated Request/i });
      expect(sendButton).toBeDisabled();
    });

    it('shows alert when trying to send request while not ready', () => {
      mockAuthService.isReady.mockReturnValue(false);
      
      // Mock window.alert
      const alertSpy = jest.spyOn(window, 'alert').mockImplementation(() => {});

      render(<AuthenticatedRequest authService={mockAuthService} />);
      
      // Force click the button (even though it should be disabled)
      const sendButton = screen.getByRole('button', { name: /Send Authenticated Request/i });
      
      // Manually trigger the click handler
      fireEvent.click(sendButton);

      expect(alertSpy).toHaveBeenCalledWith(
        'Authentication service is not ready. Please register your device first.'
      );

      alertSpy.mockRestore();
    });
  });

  describe('Props and Configuration', () => {
    it('applies custom className', () => {
      const { container } = render(
        <AuthenticatedRequest 
          authService={mockAuthService} 
          className="custom-class"
        />
      );

      expect(container.firstChild).toHaveClass('authenticated-request', 'custom-class');
    });

    it('uses custom baseUrl', async () => {
      const mockResponseData = { message: 'Success' };
      const mockResponse = createMockResponse(200, mockResponseData);
      mockAuthService.makeAuthenticatedRequest.mockResolvedValue(mockResponse);

      render(
        <AuthenticatedRequest 
          authService={mockAuthService} 
          baseUrl="https://api.example.com"
        />
      );
      
      const sendButton = screen.getByRole('button', { name: /Send Authenticated Request/i });
      fireEvent.click(sendButton);

      await waitFor(() => {
        expect(mockAuthService.makeAuthenticatedRequest).toHaveBeenCalledWith(
          '/api/protected/test',
          expect.any(Object)
        );
      });
    });

    it('calls onRequestComplete callback on success', async () => {
      const mockResponseData = { message: 'Success' };
      const mockResponse = createMockResponse(200, mockResponseData);
      mockAuthService.makeAuthenticatedRequest.mockResolvedValue(mockResponse);

      const onComplete = jest.fn();
      render(
        <AuthenticatedRequest 
          authService={mockAuthService} 
          onRequestComplete={onComplete}
        />
      );
      
      const sendButton = screen.getByRole('button', { name: /Send Authenticated Request/i });
      fireEvent.click(sendButton);

      await waitFor(() => {
        expect(onComplete).toHaveBeenCalledWith(
          mockResponse,
          expect.objectContaining({
            url: '/api/protected/test',
            method: 'GET'
          })
        );
      });
    });

    it('calls onRequestError callback on failure', async () => {
      const mockError = new Error('Request failed');
      mockAuthService.makeAuthenticatedRequest.mockRejectedValue(mockError);

      const onError = jest.fn();
      render(
        <AuthenticatedRequest 
          authService={mockAuthService} 
          onRequestError={onError}
        />
      );
      
      const sendButton = screen.getByRole('button', { name: /Send Authenticated Request/i });
      fireEvent.click(sendButton);

      await waitFor(() => {
        expect(onError).toHaveBeenCalledWith(
          mockError,
          expect.objectContaining({
            url: '/api/protected/test',
            method: 'GET'
          })
        );
      });
    });
  });

  describe('State Updates', () => {
    it('updates when auth state changes', () => {
      render(<AuthenticatedRequest authService={mockAuthService} />);

      // Initially ready
      expect(screen.getByText('Request Configuration')).toBeInTheDocument();

      // Simulate state change to not ready
      mockAuthService.isReady.mockReturnValue(false);
      const newState: AuthenticationState = {
        isAuthenticated: false,
        isInitialized: true,
        deviceId: null,
        hasValidKeypair: false,
        hasValidToken: false,
        lastError: null,
        tokenExpiresAt: null,
        keyRotationHistory: []
      };

      mockStateChangeCallback(newState);

      // Should now show not ready state
      expect(screen.getByText('Authentication Not Ready')).toBeInTheDocument();
    });
  });
});