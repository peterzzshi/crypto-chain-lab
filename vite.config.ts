import { defineConfig } from 'vite';

export default defineConfig({
  base: '/crypto-chain-lab/',
  root: 'web',
  build: {
    outDir: 'dist',
    emptyOutDir: true,
  },
  server: {
    port: 3000,
    watch: {
      ignored: ['**/pkg/**']
    }
  },
  optimizeDeps: {
    exclude: ['encryption_demo']
  }
});
