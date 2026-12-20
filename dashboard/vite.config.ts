import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: { host: true, port: 5173 },
  build: {
    rolldownOptions: {
      output: {
        // Split heavy vendors so charts (Recharts/d3) cache separately from the
        // React runtime and the app shell.
        codeSplitting: {
          groups: [
            { name: "react", test: /node_modules[\\/](react|react-dom|scheduler)[\\/]/ },
            { name: "charts", test: /node_modules[\\/](recharts|d3-[^\\/]+|victory-vendor|internmap)[\\/]/ },
          ],
        },
      },
    },
  },
});
