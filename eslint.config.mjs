// ESLint's recommended rules, run in CI on every push and pull request.
//
// Two rules are relaxed on purpose. A name that starts with an underscore
// marks a value kept unused deliberately (a destructured field dropped, a
// handler argument the signature requires). An empty catch marks a failure
// that is expected and changes nothing, such as closing a socket that is
// already closing; each one carries a comment saying why.
import js from '@eslint/js'
import globals from 'globals'

export default [
  { ignores: ['node_modules/', 'coverage/', 'dist/', 'vendor/'] },
  js.configs.recommended,
  {
    languageOptions: {
      ecmaVersion: 'latest',
      sourceType: 'module',
      globals: { ...globals.node },
    },
    rules: {
      'no-unused-vars': ['error', {
        argsIgnorePattern: '^_',
        varsIgnorePattern: '^_',
        destructuredArrayIgnorePattern: '^_',
      }],
      'no-empty': ['error', { allowEmptyCatch: true }],
    },
  },
  { files: ['**/*.cjs'], languageOptions: { sourceType: 'commonjs' } },
]
