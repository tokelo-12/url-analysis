/**
 * Backend Proxy for URL Intelligence Application
 * Handles all Cohere API calls securely with the API key stored server-side
 */

const express = require('express');
const cors = require('cors');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(cors());
app.use(express.json());

// Get Cohere API key from environment variables (never exposed to frontend)
const COHERE_API_KEY = process.env.COHERE_API_KEY;

if (!COHERE_API_KEY) {
  console.error('ERROR: Cohere API key not found in environment variables!');
  console.error('Please set COHERE_API_KEY in your .env file');
  process.exit(1);
}

// Authentication middleware (simplified for example)
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1]; // Bearer TOKEN

  if (!token) {
    return res.status(401).json({ error: 'Access denied. No token provided.' });
  }

  // In a real implementation, you would verify the JWT token here
  // For this example, we'll just check if it matches a dummy valid token
  if (token !== process.env.AUTH_TOKEN) {
    return res.status(403).json({ error: 'Invalid token.' });
  }

  next();
};

// Rate limiting middleware
const rateLimit = require('express-rate-limit');
const limiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 5, // Limit each IP to 5 requests per windowMs
  message: {
    error: 'Rate limit exceeded. Please try again later.'
  }
});

// Apply rate limiting to all requests
app.use(limiter);

// Main analysis endpoint
app.post('/api/analyze-threat', authenticateToken, async (req, res) => {
  try {
    const { type, input, prompt } = req.body;

    if (!input || !prompt) {
      return res.status(400).json({ error: 'Missing required fields: input and prompt' });
    }

    // Validate input format
    if (type === 'url') {
      try {
        new URL(input);
      } catch (e) {
        return res.status(400).json({ error: 'Invalid URL format' });
      }
    }

    // Call Cohere API securely from backend
    const cohereResponse = await fetch('https://api.cohere.com/v2/chat', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${COHERE_API_KEY}`,
        'X-Client-Name': 'url-intelligence-backend'
      },
      body: JSON.stringify({
        model: 'command-r-plus-08-2024',
        messages: [
          {
            role: 'system',
            content: `You are URL Intelligence, the "Truecaller" for digital safety in South Africa. 
Analyze inputs for phishing and social engineering, specifically targeting South African scams (SARS, SAPO, local banks, and Business Email Compromise/Invoice interception).

For emails, evaluate the sender address against the brand name and check for fraudulent financial instructions or urgency.

Always respond ONLY with a valid JSON object — no markdown, no preamble, no backticks.
JSON schema:
{
  "risk_score": number 0-100,
  "confidence": number 0-100,
  "risk_level": "SAFE" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL",
  "phishing_probability": "Low" | "Medium" | "High" | "Very High",
  "malware_risk": "Low" | "Medium" | "High" | "Very High",
  "social_engineering": "None" | "Low" | "Medium" | "High",
  "threat_indicators": [{"text": string, "severity": "low"|"medium"|"high"}],
  "safe_signals": [{"text": string}],
  "detected_techniques": [{"name": string, "severity": "low"|"medium"|"high"}],
  "recommendation": string (1-2 sentences, actionable advice),
  "explanation": string (2-3 sentences, plain English summary)
}`
          },
          { role: 'user', content: prompt }
        ]
      })
    });

    if (!cohereResponse.ok) {
      const errorData = await cohereResponse.json().catch(() => ({}));
      console.error('Cohere API error:', errorData);
      
      if (cohereResponse.status === 401) {
        return res.status(500).json({ error: 'Invalid Cohere API key on server' });
      }
      
      return res.status(cohereResponse.status).json({ 
        error: `Cohere API error: ${errorData.message || 'Unknown error'}` 
      });
    }

    const data = await cohereResponse.json();

    // Extract the response from Cohere
    let raw = '';
    if (data.message?.content) {
      for (const block of data.message.content) {
        if (block.type === 'text') { 
          raw = block.text; 
          break; 
        }
      }
    } else if (data.text) {
      raw = data.text;
    }

    if (!raw) {
      return res.status(500).json({ error: 'Empty response from Cohere' });
    }

    let result;
    try {
      result = JSON.parse(raw.replace(/```json|```/g, '').trim());
    } catch (parseError) {
      // Try to extract JSON from response
      const match = raw.match(/\{[\s\S]*\}/);
      if (match) {
        try {
          result = JSON.parse(match[0]);
        } catch (secondParseError) {
          console.error('Failed to parse Cohere response:', raw);
          return res.status(500).json({ error: 'Could not parse Cohere response' });
        }
      } else {
        console.error('No JSON found in Cohere response:', raw);
        return res.status(500).json({ error: 'Invalid response format from AI' });
      }
    }

    // Send the result back to the frontend
    res.json({ result, input, type });
  } catch (error) {
    console.error('Server error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Health check endpoint
app.get('/', (req, res) => {
  res.json({ message: 'URL Intelligence Backend Proxy is running securely' });
});

// Start the server
app.listen(PORT, () => {
  console.log(`URL Intelligence Backend Proxy running on port ${PORT}`);
  console.log('Cohere API key is securely stored on the server');
});

module.exports = app;