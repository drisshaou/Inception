const express = require("express");
const app = express();

const PORT = 3000; // lire le port via variable d'env

app.use(express.static("public"));

app.listen(PORT, () => {
  console.log(`Server started http://localhost:${PORT}`);
});
