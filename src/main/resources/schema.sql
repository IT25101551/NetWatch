CREATE TABLE IF NOT EXISTS alerts (
                                      id INT AUTO_INCREMENT PRIMARY KEY,
                                      ts DOUBLE PRECISION, rule_name VARCHAR(60), severity VARCHAR(10),
    src VARCHAR(45), dst VARCHAR(45), detail VARCHAR(200), status VARCHAR(20)
    );