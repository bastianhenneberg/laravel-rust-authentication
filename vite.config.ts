import { defineConfig } from 'vite-plus';

export default defineConfig({
    lint: {
        ignorePatterns: [
            'target/**',
            'resources/js/actions/**',
            'resources/js/wayfinder/**',
            // The framework's skills, copied as they come: the script that finds its docs prints the path.
            '.agents/skills/**',
            '.claude/skills/**',
        ],
        // No leftovers: debug output, TODO notes and silenced checks without a reason.
        rules: {
            'no-console': 'error',
            'no-warning-comments': 'error',
            'typescript/ban-ts-comment': 'error',
            'unicorn/no-abusive-eslint-disable': 'error',
        },
        options: { denyWarnings: true, typeAware: true, typeCheck: true },
    },
    fmt: {
        printWidth: 120,
        tabWidth: 4,
        singleQuote: true,
        ignorePatterns: [
            '**/*.md',
            'target/**',
            'skills-lock.json',
            'resources/js/actions/**',
            'resources/js/wayfinder/**',
        ],
    },
    test: {
        environment: 'happy-dom',
        // In an application `@/components/ui` holds its shadcn/ui components; here plain stand-ins.
        alias: {
            '@/components/ui': '/resources/js/tests/shadcn',
            '@/wayfinder': '/resources/js/wayfinder',
        },
        projects: [
            {
                extends: true,
                test: {
                    name: 'pages',
                    include: ['resources/js/tests/pages/**/*.test.{ts,tsx}'],
                    setupFiles: ['resources/js/tests/setup.ts'],
                },
            },
            // With Inertia's own router, for what it does to the address and the history.
            {
                extends: true,
                test: { name: 'inertia', include: ['resources/js/tests/inertia/**/*.test.{ts,tsx}'] },
            },
        ],
    },
});
