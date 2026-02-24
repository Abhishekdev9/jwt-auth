/**
 * Main App Component
 * 
 * Demonstrates the complete JWT authentication system with device keypair security.
 * Provides a comprehensive example of how to integrate all authentication components
 * into a React application with proper error handling, loading states, and user feedback.
 * 
 * Features:
 * - Complete authentication flow demonstration
 * - Device registration and management
 * - Authenticated request testing
 * - Real-time authentication state display
 * - Error handling and recovery
 * - Responsive design
 * 
 * Requirements: All frontend requirements
 */

import { useState, useCallback } from 'react';
import useAuthentication from './hooks/useAuthentication';
import './components/components.css';

interface AppState {
  activeTab: 'registration' | 'requests' | 'status';
  showAdvanced: boolean;
}

function App() {
  const [appState, setAppState] = useState<AppState>({
    activeTab: 'registration',
    showAdvanced: false
  });

  // Initialize authentication with configuration
  const {
    authState,
    authService,
    isLoading,
    error,
    registerDevice,
    logout,
    rotateKeys,
    isReady,
    clearError
  } = useAuthentication({
    config: {
      baseUrl: 'http://localhost:3003',
      enableLogging: true
    },
    autoInitialize: true,
    onStateChange: (state) => {
      console.log('Authentication state changed:', state);
    },
    onError: (err) => {
      console.error('Authentication error:', err);
    }
  });

  /**
   * Handles tab switching
   */
  const handleTabChange = useCallback((tab: AppState['activeTab']) => {
    setAppState(prev => ({ ...prev, activeTab: tab }));
  }, []);

  /**
   * Toggles advanced view
   */
  const toggleAdvanced = useCallback(() => {
    setAppState(prev => ({ ...prev, showAdvanced: !prev.showAdvanced }));
  }, []);

  /**
   * Renders the navigation tabs
   */
  const renderNavigation = () => {
    const tabs = [
      { key: 'registration', label: 'Device Registration', icon: '🔐' },
      { key: 'requests', label: 'API Requests', icon: '🌐' },
      { key: 'status', label: 'Auth Status', icon: '📊' }
    ] as const;

    return (
      <nav className="app-navigation">
        <div className="app-navigation__tabs">
          {tabs.map(tab => (
            <button
              key={tab.key}
              onClick={() => handleTabChange(tab.key)}
              className={`app-navigation__tab ${appState.activeTab === tab.key ? 'active' : ''}`}
              disabled={isLoading}
            >
              <span className="app-navigation__tab-icon">{tab.icon}</span>
              <span className="app-navigation__tab-label">{tab.label}</span>
            </button>
          ))}
        </div>
        <div className="app-navigation__controls">
          <button
            onClick={toggleAdvanced}
            className="app-navigation__toggle"
            title="Toggle advanced view"
          >
            {appState.showAdvanced ? '👁️‍🗨️' : '👁️'} Advanced
          </button>
        </div>
      </nav>
    );
  };

  /**
   * Renders the authentication status panel
   */
  const renderAuthStatus = () => {
    return (
      <div className="auth-status">
        <h2>Authentication Status</h2>

        <div className="auth-status__overview">
          <div className={`auth-status__indicator ${isReady ? 'ready' : 'not-ready'}`}>
            <div className="auth-status__indicator-icon">
              {isReady ? '✅' : '⚠️'}
            </div>
            <div className="auth-status__indicator-text">
              <strong>{isReady ? 'Ready' : 'Not Ready'}</strong>
              <p>{isReady ? 'System is ready for authenticated requests' : 'Complete setup to enable authenticated requests'}</p>
            </div>
          </div>
        </div>

        <div className="auth-status__details">
          <div className="auth-status__section">
            <h3>System State</h3>
            <div className="auth-status__grid">
              <div className="auth-status__item">
                <span className="auth-status__label">Initialized:</span>
                <span className={`auth-status__value ${authState.isInitialized ? 'success' : 'error'}`}>
                  {authState.isInitialized ? '✅ Yes' : '❌ No'}
                </span>
              </div>
              <div className="auth-status__item">
                <span className="auth-status__label">Authenticated:</span>
                <span className={`auth-status__value ${authState.isAuthenticated ? 'success' : 'error'}`}>
                  {authState.isAuthenticated ? '✅ Yes' : '❌ No'}
                </span>
              </div>
              <div className="auth-status__item">
                <span className="auth-status__label">Valid Keypair:</span>
                <span className={`auth-status__value ${authState.hasValidKeypair ? 'success' : 'error'}`}>
                  {authState.hasValidKeypair ? '✅ Yes' : '❌ No'}
                </span>
              </div>
              <div className="auth-status__item">
                <span className="auth-status__label">Valid Token:</span>
                <span className={`auth-status__value ${authState.hasValidToken ? 'success' : 'error'}`}>
                  {authState.hasValidToken ? '✅ Yes' : '❌ No'}
                </span>
              </div>
            </div>
          </div>

          {authState.deviceId && (
            <div className="auth-status__section">
              <h3>Device Information</h3>
              <div className="auth-status__device-info">
                <div className="auth-status__item">
                  <span className="auth-status__label">Device ID:</span>
                  <code className="auth-status__code">{authState.deviceId}</code>
                </div>
                {authState.tokenExpiresAt && (
                  <div className="auth-status__item">
                    <span className="auth-status__label">Token Expires:</span>
                    <span className="auth-status__value">
                      {authState.tokenExpiresAt.toLocaleString()}
                    </span>
                  </div>
                )}
              </div>
            </div>
          )}

          {authState.keyRotationHistory.length > 0 && (
            <div className="auth-status__section">
              <h3>Key Rotation History</h3>
              <div className="auth-status__history">
                {authState.keyRotationHistory.slice(0, 5).map((rotation: { rotatedAt: Date; reason: string }, index: number) => (
                  <div key={index} className="auth-status__history-item">
                    <span className="auth-status__history-date">
                      {rotation.rotatedAt.toLocaleString()}
                    </span>
                    <span className="auth-status__history-reason">
                      {rotation.reason}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {appState.showAdvanced && (
            <div className="auth-status__section">
              <h3>Advanced Controls</h3>
              <div className="auth-status__controls">
                <button
                  onClick={() => rotateKeys('Manual rotation from status panel')}
                  disabled={isLoading || !authState.hasValidKeypair}
                  className="auth-status__button auth-status__button--secondary"
                >
                  Rotate Keys
                </button>
                <button
                  onClick={logout}
                  disabled={isLoading || !authState.isAuthenticated}
                  className="auth-status__button auth-status__button--danger"
                >
                  Logout
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    );
  };

  /**
   * Renders the current error if any
   */
  const renderError = () => {
    if (!error) return null;

    return (
      <div className="app-error" role="alert">
        <div className="app-error__content">
          <div className="app-error__icon">⚠️</div>
          <div className="app-error__message">
            <strong>Error:</strong> {error.message}
          </div>
          <button
            onClick={clearError}
            className="app-error__close"
            title="Dismiss error"
          >
            ✕
          </button>
        </div>
      </div>
    );
  };



  return (
    <div className="app">
      <header className="app-header">
        <div className="app-header__content">
          <h1>JWT Authentication System</h1>
          <p>Frontend with Device Keypair Security</p>
          <div className="app-header__status">
            <span className={`app-header__status-indicator ${isReady ? 'ready' : 'not-ready'}`}>
              {isReady ? '🟢 Ready' : '🟡 Setup Required'}
            </span>
          </div>
        </div>
      </header>

      {renderError()}
      {renderNavigation()}

      <main className="app-main">
        {appState.activeTab === 'registration' && (
          <div className="simple-registration" style={{ padding: '40px', textAlign: 'center', backgroundColor: '#1a1a2e', borderRadius: '8px', margin: '20px' }}>
            <h2 style={{ color: '#fff', marginBottom: '20px' }}>Device Registration - FULL SECURITY</h2>
            <p style={{ color: '#aaa', marginBottom: '30px' }}>
              Click the button below to register this device with full security (keypair generation + challenge-response).
            </p>

            <button
              onClick={async () => {
                console.log('🔐 FULL SECURITY REGISTRATION STARTED');
                const btn = document.activeElement as HTMLButtonElement;
                if (btn) {
                  btn.disabled = true;
                  btn.textContent = 'Generating keypair...';
                }

                try {
                  console.log('🔐 Calling authService.registerDevice()...');

                  // Use the full security registration from authService
                  const result = await registerDevice();

                  console.log('✅ Full security registration complete:', result);

                  alert('✅ Registration successful with FULL SECURITY!\n\n' +
                    'Device ID: ' + result.deviceId + '\n\n' +
                    'Security features enabled:\n' +
                    '✅ ECDSA P-256 keypair generated\n' +
                    '✅ Public key sent to backend\n' +
                    '✅ JWT token received\n' +
                    '✅ Challenge-response ready\n\n' +
                    'You can now use the API Requests tab.');

                  // Switch to requests tab
                  setAppState(prev => ({ ...prev, activeTab: 'requests' }));
                } catch (error) {
                  console.error('❌ Registration error:', error);
                  alert('❌ Registration failed: ' + (error instanceof Error ? error.message : 'Unknown error'));
                } finally {
                  if (btn) {
                    btn.disabled = false;
                    btn.textContent = '🔐 Register with Full Security';
                  }
                }
              }}
              style={{
                padding: '15px 40px',
                fontSize: '18px',
                backgroundColor: '#dc2626',
                color: 'white',
                border: 'none',
                borderRadius: '6px',
                cursor: 'pointer',
                fontWeight: 'bold',
                boxShadow: '0 4px 6px rgba(0,0,0,0.3)'
              }}
              onMouseOver={(e) => e.currentTarget.style.backgroundColor = '#b91c1c'}
              onMouseOut={(e) => e.currentTarget.style.backgroundColor = '#dc2626'}
            >
              🔐 Register with Full Security
            </button>

            <div style={{ marginTop: '30px', padding: '15px', backgroundColor: '#2a2a3e', borderRadius: '4px', color: '#aaa', fontSize: '14px' }}>
              <strong style={{ color: '#fff' }}>Full Security Features:</strong>
              <ul style={{ textAlign: 'left', marginTop: '10px', lineHeight: '1.8' }}>
                <li>🔐 ECDSA P-256 keypair generation (Web Crypto API)</li>
                <li>🔐 Public key sent to backend (PEM format)</li>
                <li>🔐 Private key stays in browser (never transmitted)</li>
                <li>🔐 Challenge-response authentication</li>
                <li>🔐 Request signatures (device + payload)</li>
                <li>🔐 Nonce validation (single-use)</li>
                <li>🔐 Timestamp validation (30-second window)</li>
                <li>🔐 JWT tokens (24-hour expiry)</li>
              </ul>
            </div>

            {authState.deviceId && (
              <div style={{ marginTop: '20px', padding: '15px', backgroundColor: '#1e4620', borderRadius: '4px', border: '1px solid #2d6a2f' }}>
                <div style={{ color: '#4ade80', fontWeight: 'bold', marginBottom: '10px' }}>✅ Already Registered</div>
                <div style={{ color: '#86efac', fontSize: '14px' }}>
                  Device ID: {authState.deviceId.substring(0, 16)}...
                </div>
                <button
                  onClick={async () => {
                    await logout();
                    alert('Logged out! You can register again.');
                    window.location.reload();
                  }}
                  style={{
                    marginTop: '10px',
                    padding: '8px 16px',
                    fontSize: '14px',
                    backgroundColor: '#dc2626',
                    color: 'white',
                    border: 'none',
                    borderRadius: '4px',
                    cursor: 'pointer'
                  }}
                >
                  Logout & Re-register
                </button>
              </div>
            )}
          </div>
        )}

        {appState.activeTab === 'requests' && (
          <div style={{ padding: '40px', backgroundColor: '#1a1a2e', borderRadius: '8px', margin: '20px' }}>
            <h2 style={{ color: '#fff', marginBottom: '20px' }}>Test API Request - FULL SECURITY</h2>

            {!isReady ? (
              <div style={{ padding: '30px', backgroundColor: '#2a2a3e', borderRadius: '4px', textAlign: 'center' }}>
                <div style={{ fontSize: '48px', marginBottom: '20px' }}>⚠️</div>
                <h3 style={{ color: '#fbbf24', marginBottom: '10px' }}>Not Ready</h3>
                <p style={{ color: '#aaa', marginBottom: '20px' }}>Please register your device first with full security.</p>
                <button
                  onClick={() => setAppState(prev => ({ ...prev, activeTab: 'registration' }))}
                  style={{
                    padding: '12px 24px',
                    fontSize: '16px',
                    backgroundColor: '#007bff',
                    color: 'white',
                    border: 'none',
                    borderRadius: '4px',
                    cursor: 'pointer'
                  }}
                >
                  Go to Registration
                </button>
              </div>
            ) : (
              <div>
                <div style={{ marginBottom: '20px', padding: '15px', backgroundColor: '#1e4620', borderRadius: '4px', border: '1px solid #2d6a2f' }}>
                  <div style={{ color: '#4ade80', fontWeight: 'bold', marginBottom: '5px' }}>✅ Full Security Enabled</div>
                  <div style={{ color: '#86efac', fontSize: '14px' }}>
                    Device ID: {authState.deviceId}
                  </div>
                  <div style={{ color: '#86efac', fontSize: '12px', marginTop: '5px' }}>
                    Keypair: {authState.hasValidKeypair ? '✅ Valid' : '❌ Invalid'} |
                    Token: {authState.hasValidToken ? '✅ Valid' : '❌ Invalid'}
                  </div>
                </div>

                <button
                  onClick={async () => {
                    const btn = document.activeElement as HTMLButtonElement;
                    if (btn) {
                      btn.disabled = true;
                      btn.textContent = 'Calling API with full security...';
                    }

                    try {
                      console.log('🔐 Making authenticated request with full security...');

                      // Use authService to make authenticated request with full security
                      const response = await authService.makeAuthenticatedRequest('/api/protected/profile', {
                        method: 'GET'
                      });

                      console.log('✅ Response:', response.status);
                      const data = await response.json();
                      console.log('✅ Data:', data);

                      alert('✅ API call successful with FULL SECURITY!\n\n' +
                        JSON.stringify(data, null, 2) + '\n\n' +
                        'Security validations passed:\n' +
                        '✅ Challenge-response\n' +
                        '✅ Device signature\n' +
                        '✅ Payload signature\n' +
                        '✅ Nonce validation\n' +
                        '✅ Timestamp validation\n' +
                        '✅ JWT validation');
                    } catch (error) {
                      console.error('❌ Error:', error);
                      alert('❌ API call failed: ' + (error instanceof Error ? error.message : 'Unknown error'));
                    } finally {
                      if (btn) {
                        btn.disabled = false;
                        btn.textContent = '🔐 Test Protected API (Full Security)';
                      }
                    }
                  }}
                  style={{
                    padding: '15px 40px',
                    fontSize: '18px',
                    backgroundColor: '#dc2626',
                    color: 'white',
                    border: 'none',
                    borderRadius: '6px',
                    cursor: 'pointer',
                    fontWeight: 'bold',
                    boxShadow: '0 4px 6px rgba(0,0,0,0.3)'
                  }}
                  onMouseOver={(e) => e.currentTarget.style.backgroundColor = '#b91c1c'}
                  onMouseOut={(e) => e.currentTarget.style.backgroundColor = '#dc2626'}
                >
                  🔐 Test Protected API (Full Security)
                </button>

                <div style={{ marginTop: '30px', padding: '15px', backgroundColor: '#2a2a3e', borderRadius: '4px', color: '#aaa', fontSize: '14px' }}>
                  <strong style={{ color: '#fff' }}>Full Security Flow:</strong>
                  <ul style={{ textAlign: 'left', marginTop: '10px', lineHeight: '1.8' }}>
                    <li>🔐 Request challenge from backend</li>
                    <li>🔐 Sign challenge + timestamp + nonce with device private key</li>
                    <li>🔐 Sign request payload with device private key</li>
                    <li>🔐 Send all signatures + JWT token in headers</li>
                    <li>🔐 Backend validates all security components</li>
                    <li>🔐 Returns protected data if all checks pass</li>
                  </ul>
                </div>

                <div style={{ marginTop: '20px', padding: '15px', backgroundColor: '#3b1f1f', borderRadius: '4px', border: '1px solid #7f1d1d' }}>
                  <strong style={{ color: '#fca5a5' }}>🛡️ Replay Attack Prevention:</strong>
                  <p style={{ color: '#fecaca', fontSize: '14px', marginTop: '10px', lineHeight: '1.6' }}>
                    Try copying the curl command from browser DevTools and running it again - it will fail because:
                  </p>
                  <ul style={{ textAlign: 'left', marginTop: '10px', lineHeight: '1.8', color: '#fecaca', fontSize: '14px' }}>
                    <li>❌ Challenge expires after 30 seconds</li>
                    <li>❌ Nonce can only be used once</li>
                    <li>❌ Timestamp must be within 30-second window</li>
                    <li>❌ Signature is unique to each request</li>
                  </ul>
                </div>
              </div>
            )}
          </div>
        )}

        {appState.activeTab === 'status' && renderAuthStatus()}
      </main>

      <footer className="app-footer">
        <p>
          Comprehensive JWT authentication with device keypair security, challenge-response mechanisms,
          and enterprise-grade security features.
        </p>
        {appState.showAdvanced && (
          <div className="app-footer__debug">
            <details>
              <summary>Debug Information</summary>
              <pre>{JSON.stringify(authState, null, 2)}</pre>
            </details>
          </div>
        )}
      </footer>
    </div>
  );
}

export default App;