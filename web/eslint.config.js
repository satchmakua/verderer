// Lint for the site's TypeScript helpers: every export is documented (TSDoc) and declares
// its return type. The .astro pages are checked by the Astro build itself.
import jsdoc from 'eslint-plugin-jsdoc';
import tseslint from 'typescript-eslint';

const lib = ['src/lib/**/*.ts'];

export default [
  { files: lib, ...jsdoc.configs['flat/recommended-tsdoc-error'] },
  {
    files: lib,
    languageOptions: { parser: tseslint.parser },
    plugins: { '@typescript-eslint': tseslint.plugin },
    rules: {
      'jsdoc/require-jsdoc': ['error', {
        publicOnly: true,
        require: { FunctionDeclaration: true, ClassDeclaration: true, MethodDefinition: true, ArrowFunctionExpression: true },
        contexts: ['TSInterfaceDeclaration', 'TSTypeAliasDeclaration', 'TSEnumDeclaration'],
      }],
      '@typescript-eslint/explicit-module-boundary-types': 'error',
      // One blank line between the description and the first tag, as TSDoc writes it.
      'jsdoc/tag-lines': ['error', 'any', { startLines: 1 }],
    },
  },
];
