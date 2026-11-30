-- Run with: docker compose exec -T postgres psql -U postgres < demo.sql
create table if not exists customers (id int primary key, email text unique, name text);

-- A slow query with bind parameters: the text parameter is masked, the number is kept
select pg_sleep($1), $2 as name, $3 as customer_id \bind 0.3 'Ivan Petrov, +7 701 000 00 00' 42 \g

-- A slow multi-line query
select pg_sleep(0.2),
       count(*)
from customers
where id in (1, 2, 3);

-- An error: the key value in the message is masked
insert into customers values ($1, $2, $3) \bind 1 'ivan@example.com' 'Ivan' \g
insert into customers values ($1, $2, $3) \bind 2 'ivan@example.com' 'Ivan again' \g
