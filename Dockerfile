FROM node:20-alpine

WORKDIR /app

COPY package.json ./
RUN npm install --omit=dev

COPY src/mikrotik.js ./src/mikrotik.js
COPY index.js ./index.js

CMD ["node", "index.js"]
