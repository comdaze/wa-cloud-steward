import js from '@eslint/js'
import globals from 'globals'
import react from 'eslint-plugin-react'
import i18next from 'eslint-plugin-i18next'

// Design 8.3: user-visible text must go through t(). The i18next rule covers JSX text and the listed
// attributes; the no-restricted-syntax rule covers what it cannot see (column definitions, chart labels,
// menu items written as object literals). Column definitions are written as hooks such as useColumns(t).
const TEXT_PROPS = 'header|label|description|ariaLabel|placeholder|title|alt|text|loadingText|errorText|constraintText'

const i18nRules = {
  'i18next/no-literal-string': ['error', {
    mode: 'jsx-text-only',
    'jsx-attributes': { include: ['header', 'description', 'placeholder', 'ariaLabel', 'ariaLabels', 'label', 'title', 'alt'] },
    words: { exclude: ['^[^A-Za-z]*$', '^[A-Z_-]+$'] },
  }],
  'no-restricted-syntax': ['error',
    { selector: `Property[key.name=/^(${TEXT_PROPS})$/][value.type='Literal'][value.value=/[A-Za-z]/]`,
      message: 'User-visible text must use t() (design 8.3).' },
    { selector: `Property[key.name=/^(${TEXT_PROPS})$/][value.type='TemplateLiteral']`,
      message: 'User-visible text must use t() (design 8.3).' },
  ],
}

export default [
  { ignores: ['dist', 'dist-portal', 'node_modules'] },
  js.configs.recommended,
  {
    files: ['src/**/*.{js,jsx}'],
    languageOptions: { ecmaVersion: 2023, sourceType: 'module', globals: { ...globals.browser, ...globals.node, ...globals.vitest },
      parserOptions: { ecmaFeatures: { jsx: true } } },
    plugins: { react },
    settings: { react: { version: 'detect' } },
    rules: {
      'react/jsx-uses-react': 'error',
      'react/jsx-uses-vars': 'error',
      'no-unused-vars': ['warn', { args: 'none', caughtErrors: 'none', varsIgnorePattern: '^_' }],
      'no-empty': ['error', { allowEmptyCatch: true }],
      // existing report code predates the linter; these two are style rules there
      'no-prototype-builtins': 'off',
      'no-case-declarations': 'off',
    },
  },
  // The portal and the report components wired to t() are held to the i18n rules. Components not yet
  // wired are listed in docs under "not translated yet" and move into this list as they are converted.
  {
    files: ['src/portal/**/*.{js,jsx}', 'src/i18n/**/*.{js,jsx}', 'src/App.jsx', 'src/components/{TopNavigation,SideNavigation,EmptyState,SkipToContent,Dashboard,RiskSummary,ServiceDetail,FrameworkDetail,FindingsPage,CustomPage,GuardDutyDetail,SuppressionModal,ErrorBoundary,CostOptimizationPage,TrustedAdvisorPage}.jsx'],
    plugins: { i18next },
    rules: i18nRules,
  },
  { files: ['src/**/__tests__/**', 'src/**/*.test.*'], rules: { 'i18next/no-literal-string': 'off', 'no-restricted-syntax': 'off' } },
]
