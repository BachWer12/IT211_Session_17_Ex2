
Lỗi nằm ở đoạn mã

```java
if (StringUtils.hasText(jwt) && tokenProvider.validateToken(jwt, null))

```

Trong thiết kế JWT với Spring Security, Phương thức ValidateToken() Thường có dạng:

```java


public boolean validateToken(String token, UserDetails userDetails)



```
Và thực hiện kiểm tra:


```java

String username = extractUsername(token):
return username.equals(userDetails.getUsername())  && !isTokenExpired(token);
```
Tuy nhiên trong JwtAuthenticationFilter lại truyền:

```java
tokenProvider.validateToken(jwt, null)
```


Khi đó:

* userDetails = null
* userDetails.getUsername() không thể thực hiện được
* validateToken() sẽ trả về false hoặc phát sinh NullPointerException
* Điều kiện if thất bại
* Không tải được UserDetails
* Không tạo Authentication
* Không thiết lập vào SecurityContextHolder

Kết quả: 403 Forbidden







