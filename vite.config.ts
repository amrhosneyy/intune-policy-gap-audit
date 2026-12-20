import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
    // relative asset paths, so dist works from a project path such as
    // username.github.io/intune-policy-gap-audit/. Serve it over http: a module
    // script fetched over file:// is blocked by CORS, so opening index.html from
    // disk shows a blank page.
    base: './',
    plugins: [react()],
});
