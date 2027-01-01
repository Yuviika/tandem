import "dotenv/config";
import cors from "cors";
import express from "express";
import { z } from "zod";

const envSchema = z.object({
  API_PORT: z.coerce.number().int().positive().default(4000),
  WEB_ORIGIN: z.string().url().default("http://localhost:3000")
});

const env = envSchema.parse(process.env);
const app = express();

app.use(cors({ origin: env.WEB_ORIGIN, credentials: true }));
app.use(express.json());

app.get("/api/v1/health", (_request, response) => {
  response.json({
    status: "ok",
    service: "tandem-api"
  });
});

app.listen(env.API_PORT, () => {
  console.log(`TANDEM API listening on http://localhost:${env.API_PORT}`);
});