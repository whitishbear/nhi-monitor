FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production HOST=0.0.0.0 NHI_DB=/data/nhi.db REPORTS_DIR=/data/reports MAIL_OUTBOX=/data/outbox HR_CSV=/hr/employees.csv SCAN_ROOTS=
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY src ./src
COPY policy ./policy
RUN mkdir /data && chown node /data
USER node
EXPOSE 3008
CMD ["node", "--disable-warning=ExperimentalWarning", "src/web/server.js"]
