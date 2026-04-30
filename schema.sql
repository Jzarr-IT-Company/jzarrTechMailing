CREATE TABLE IF NOT EXISTS admin_users (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT,
  email VARCHAR(190) NOT NULL,
  name VARCHAR(160) NULL,
  role VARCHAR(40) NOT NULL DEFAULT 'manager',
  parent_manager_id INT UNSIGNED NULL,
  password_hash VARCHAR(255) NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY admin_users_email_unique (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS leads (
  id CHAR(36) NOT NULL,
  form_id VARCHAR(80) NOT NULL DEFAULT 'contact',
  name VARCHAR(160) NOT NULL,
  email VARCHAR(190) NOT NULL,
  whatsapp VARCHAR(40) NULL,
  occupation VARCHAR(160) NULL,
  service VARCHAR(190) NULL,
  timeline VARCHAR(120) NULL,
  subject VARCHAR(190) NULL,
  message TEXT NOT NULL,
  status VARCHAR(40) NOT NULL DEFAULT 'new',
  amount DECIMAL(12,2) NULL,
  assigned_manager_id INT UNSIGNED NULL,
  assigned_agent_id INT UNSIGNED NULL,
  admin_note TEXT NULL,
  created_at DATETIME NOT NULL,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY leads_created_at_index (created_at),
  KEY leads_email_index (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
