-- Postgres entrypoint init: create the Identity database alongside the main
-- catalog DB. POSTGRES_DB only creates one database; the AppIdentityDbContext
-- needs a second one. Both databases share the eshop role.
CREATE DATABASE eshop_identity OWNER eshop;
