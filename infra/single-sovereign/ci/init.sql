CREATE ROLE rout_app LOGIN PASSWORD 'ci-rout-app-password';
GRANT CONNECT ON DATABASE rout TO rout_app;
