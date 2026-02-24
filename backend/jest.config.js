export default {
  preset: 'ts-jest/presets/default-esm',
  extensionsToTreatAsEsm: ['.ts'],
  testEnvironment: 'node',
  roots: ['<rootDir>/src'],
  testMatch: [
    '**/__tests__/**/*.+(ts|js)',
    '**/*.(test|spec).+(ts|js)'
  ],
  transform: {
    '^.+\\.ts$': ['ts-jest', {
      useESM: true,
    }],
  },
  collectCoverageFrom: [
    'src/**/*.ts',
    '!src/**/*.d.ts',
    '!src/server.ts'
  ],
  moduleNameMapper: {
    '^@/(.*)$': '<rootDir>/src/$1',
  },
  testTimeout: 30000, // Increased timeout for property-based tests
  moduleFileExtensions: ['ts', 'js', 'json', 'node'],
  passWithNoTests: true,
  // Force Jest to exit after tests complete
  forceExit: true,
  detectOpenHandles: true,
  // Disable watch mode by default
  watchman: false,
  // Ensure Jest doesn't hang on open handles
  openHandlesTimeout: 5000,
  // Coverage configuration
  coverageDirectory: 'coverage',
  coverageReporters: ['text', 'lcov', 'html'],
  coverageThreshold: {
    global: {
      branches: 80,
      functions: 80,
      lines: 80,
      statements: 80
    }
  },
  // Setup files for property-based testing
  setupFilesAfterEnv: ['<rootDir>/src/setupTests.ts'],
  // Reduce verbosity to prevent infinite output
  verbose: false,
  // Limit workers to prevent resource issues
  maxWorkers: 1,
};