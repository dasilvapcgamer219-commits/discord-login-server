require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { Client, GatewayIntentBits } = require('discord.js');

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware de segurança
app.use(helmet()); // Protege contra vulnerabilidades conhecidas
app.use(cors()); // Permite requisições de qualquer origem
app.use(express.json()); // Parse JSON

// Rate Limiting - Máximo 10 requisições por minuto por IP
const limiter = rateLimit({
  windowMs: 1 * 60 * 1000, // 1 minuto
  max: 10, // Limite de 10 requests por minuto
  message: { 
    success: false, 
    message: 'Muitas tentativas. Aguarde 1 minuto.' 
  },
  standardHeaders: true,
  legacyHeaders: false,
});

app.use('/verify', limiter);

// Inicializar bot do Discord
const client = new Client({
  intents: [
    GatewayIntentBits.Guilds,
    GatewayIntentBits.GuildMembers,
  ],
});

let botReady = false;

client.once('ready', () => {
  console.log(`✅ Bot conectado como ${client.user.tag}`);
  botReady = true;
});

client.login(process.env.DISCORD_TOKEN);

// Middleware de autenticação - Verifica API Key
function authenticateAPIKey(req, res, next) {
  const apiKey = req.headers['x-api-key'];
  
  if (!apiKey) {
    return res.status(401).json({ 
      success: false, 
      message: 'API Key não fornecida' 
    });
  }
  
  if (apiKey !== process.env.API_KEY) {
    return res.status(403).json({ 
      success: false, 
      message: 'API Key inválida' 
    });
  }
  
  next();
}

// Rota de verificação de saúde
app.get('/', (req, res) => {
  res.json({ 
    status: 'online', 
    bot_ready: botReady 
  });
});

// Rota principal de verificação
app.post('/verify', authenticateAPIKey, async (req, res) => {
  try {
    const { discord_id } = req.body;
    
    // Validação de input
    if (!discord_id) {
      return res.status(400).json({ 
        success: false, 
        message: 'Discord ID não fornecido' 
      });
    }
    
    // Verificar se é um número válido
    if (!/^\d{17,19}$/.test(discord_id)) {
      return res.status(400).json({ 
        success: false, 
        message: 'Discord ID inválido' 
      });
    }
    
    // Verificar se o bot está pronto
    if (!botReady) {
      return res.status(503).json({ 
        success: false, 
        message: 'Bot ainda não está conectado. Aguarde...' 
      });
    }
    
    // Buscar o servidor
    const guild = await client.guilds.fetch(process.env.GUILD_ID);
    
    if (!guild) {
      return res.status(500).json({ 
        success: false, 
        message: 'Servidor Discord não encontrado' 
      });
    }
    
    // Buscar o membro
    let member;
    try {
      member = await guild.members.fetch(discord_id);
    } catch (error) {
      return res.status(404).json({ 
        success: false, 
        message: 'Usuário não encontrado no servidor' 
      });
    }
    
    // Verificar se o membro tem o cargo
    const hasRole = member.roles.cache.has(process.env.ROLE_ID);
    
    if (hasRole) {
      return res.json({ 
        success: true, 
        authorized: true,
        username: member.user.username,
        display_name: member.user.displayName || member.user.globalName || member.user.username, // ADICIONADO AQUI
        user_id: member.user.id
      });
    } else {
      return res.json({ 
        success: true, 
        authorized: false,
        message: 'Você não tem permissão para acessar'
      });
    }
    
  } catch (error) {
    console.error('Erro ao verificar:', error);
    return res.status(500).json({ 
      success: false, 
      message: 'Erro interno do servidor' 
    });
  }
});

// Iniciar servidor
app.listen(PORT, () => {
  console.log(`🚀 Servidor rodando na porta ${PORT}`);
});

// Tratamento de erros não capturados
process.on('unhandledRejection', (error) => {
  console.error('Erro não tratado:', error);
});
