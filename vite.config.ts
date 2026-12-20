import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
    // relative asset paths, so dist works opened from disk and from a project
    // path such as username.github.io/intune-review/
    base: './',
    plugins: [react()],
});
