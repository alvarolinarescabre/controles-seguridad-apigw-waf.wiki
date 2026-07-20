# Práctica – Protección de API Gateway con WAF, CloudFront y Lambda Authorizer

## Objetivos

Al finalizar esta práctica serás capaz de:

- Proteger un API Gateway REGIONAL con AWS WAF a través de CloudFront
- Identificar y limitar el consumo de clientes B2B con API Keys + Usage Plans
- Evitar que un atacante se salte CloudFront invocando directamente el endpoint `execute-api`, usando un Lambda Authorizer con header secreto
- Diagnosticar los fallos más comunes en esta arquitectura (403 inesperados, WebACL en la región equivocada, headers no reenviados por CloudFront)

## Arquitectura

```
Partner ──HTTPS──▶ CloudFront ──▶ WAF (WebACL)
                        │
                        ▼
              API Gateway REGIONAL (eu-west-1)
                        │
              Lambda Authorizer (valida header secreto)
                        │
                        ▼
                 Lambda backend (demo)
```

## Prerrequisitos

- AWS CLI configurado, región por defecto `eu-west-1`
- Permisos para CloudFormation, API Gateway, Lambda, CloudFront, WAFv2, IAM
- `openssl` disponible en tu shell (para generar el secreto)

## Fase 0 – Backend de práctica (eu-west-1)

Despliega un API Gateway REGIONAL con un Lambda backend simple que simula tu "API de partners".

```bash
aws cloudformation deploy \
  --template-file 00-backend-eu-west-1.yaml \
  --stack-name practica-waf-backend \
  --region eu-west-1 \
  --capabilities CAPABILITY_IAM
```

Comprueba el endpoint directo (aún sin proteger):

```bash
DIRECT_URL=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-backend \
  --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='InvokeUrlDirect'].OutputValue" \
  --output text)

echo $DIRECT_URL
curl -i "$DIRECT_URL"
```

**Resultado esperado:** `403 Forbidden` — el método exige API Key (`ApiKeyRequired: true`) y aún no tienes ninguna.

## Fase 1 – WAF en us-east-1

```bash
aws cloudformation deploy \
  --template-file 01-waf-us-east-1.yaml \
  --stack-name practica-waf-acl \
  --region us-east-1 \
  --parameter-overrides AllowedDomain=dxxxxxxxxxxxxx.cloudfront.net RateLimitPerIP=2000
```

> **Nota:** el valor real de `AllowedDomain` (tu dominio de CloudFront) no lo sabrás hasta después de desplegar la Fase 2. Para esta primera pasada usa un placeholder; lo actualizarás al final del ejercicio (ver sección de "Cierre del círculo").

Guarda el ARN del WebACL:

```bash
WEBACL_ARN=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-acl \
  --region us-east-1 \
  --query "Stacks[0].Outputs[?OutputKey=='WebACLArn'].OutputValue" \
  --output text)

echo $WEBACL_ARN
```

## Fase 2 – CloudFront + Authorizer + Usage Plan (eu-west-1)

Genera el secreto de origen:

```bash
SECRET=$(openssl rand -hex 32)
```

Despliega:

```bash
aws cloudformation deploy \
  --template-file 02-cloudfront-authorizer-eu-west-1.yaml \
  --stack-name practica-waf-edge \
  --region eu-west-1 \
  --capabilities CAPABILITY_IAM \
  --parameter-overrides \
      WebACLArn=$WEBACL_ARN \
      OriginSecretHeaderValue=$SECRET
```

> El despliegue de CloudFront tarda entre 5 y 15 minutos en propagar (`Status: InProgress` → `Deployed`). Aprovecha este tiempo para revisar el código del Lambda Authorizer en la plantilla y entender qué valida.

## Fase 3 – Asociar el Authorizer al método

El Authorizer se crea pero no se asocia automáticamente (a propósito, para no romper métodos existentes en un API real). Tócalo manualmente:

```bash
API_ID=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-backend --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='ApiId'].OutputValue" --output text)

RESOURCE_ID=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-backend --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='ResourceId'].OutputValue" --output text)

AUTHORIZER_ID=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-edge --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='AuthorizerId'].OutputValue" --output text)

aws apigateway update-method \
  --rest-api-id $API_ID \
  --resource-id $RESOURCE_ID \
  --http-method GET \
  --region eu-west-1 \
  --patch-operations \
      op=replace,path=/authorizationType,value=CUSTOM \
      op=replace,path=/authorizerId,value=$AUTHORIZER_ID

aws apigateway create-deployment \
  --rest-api-id $API_ID \
  --stage-name prod \
  --region eu-west-1
```

## Validación

**1. Bypass bloqueado (endpoint directo, sin CloudFront):**

```bash
DIRECT_URL=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-edge --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='DirectEndpointForBypassTest'].OutputValue" --output text)

curl -i "$DIRECT_URL"
```
→ Esperado: `403` (el Authorizer deniega porque falta `X-Origin-Verify`)

**2. Acceso correcto vía CloudFront + API Key:**

```bash
CF_URL=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-edge --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='CloudFrontDomain'].OutputValue" --output text)

PARTNER_A_KEY_ID=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-edge --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='PartnerAKeyId'].OutputValue" --output text)

PARTNER_A_KEY_VALUE=$(aws apigateway get-api-key \
  --api-key $PARTNER_A_KEY_ID --include-value --region eu-west-1 \
  --query "value" --output text)

curl -i -H "x-api-key: $PARTNER_A_KEY_VALUE" "$CF_URL"
```
→ Esperado: `200` con el JSON del backend

**3. Acceso vía CloudFront SIN API Key:**

```bash
curl -i "$CF_URL"
```
→ Esperado: `403` (Usage Plan exige API Key)

## Cierre del círculo (opcional pero recomendado)

Ahora que conoces el dominio real de CloudFront, actualiza el WebACL para que la regla `EnforceHostHeader` apunte a él de verdad:

```bash
CF_DOMAIN=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-edge --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='CloudFrontDomain'].OutputValue" --output text \
  | sed -E 's|https://([^/]+)/.*|\1|')

aws cloudformation deploy \
  --template-file 01-waf-us-east-1.yaml \
  --stack-name practica-waf-acl \
  --region us-east-1 \
  --parameter-overrides AllowedDomain=$CF_DOMAIN RateLimitPerIP=2000
```

## Troubleshooting común

| Síntoma | Causa probable | Solución |
|---|---|---|
| `403` incluso con API Key correcta | El Authorizer con `AuthorizerResultTtlInSeconds: 0` sigue en caché de una versión anterior del código | Verifica logs en CloudWatch (`/aws/lambda/practica-waf-origin-check-authorizer`) |
| CloudFront responde `502/504` | El `OriginRequestPolicy` no reenvía el header `x-api-key`, o el `CachePolicy` está cacheando una respuesta 403 antigua | Confirma que usas `Managed-AllViewerExceptHostHeader`; invalida caché si hace falta |
| Deploy del WAF falla con `InvalidParameterException` sobre `Scope` | Intentaste desplegar el stack de WAF en una región distinta de `us-east-1` | El WebACL de scope `CLOUDFRONT` **solo** se puede crear en `us-east-1`, aunque el resto esté en `eu-west-1` |
| `update-method` da `NotFoundException` | `API_ID` o `RESOURCE_ID` vacíos porque el stack de la Fase 0 no terminó de desplegar | Revisa `aws cloudformation describe-stacks --stack-name practica-waf-backend` y espera `CREATE_COMPLETE` |
| El bypass directo NO se bloquea | Olvidaste el paso de la Fase 3 (asociar el Authorizer al método) | Repite `update-method` + `create-deployment` |

## Cleanup (obligatorio)

Borra los stacks en **orden inverso** al despliegue:

```bash
aws cloudformation delete-stack --stack-name practica-waf-edge --region eu-west-1
aws cloudformation wait stack-delete-complete --stack-name practica-waf-edge --region eu-west-1

aws cloudformation delete-stack --stack-name practica-waf-acl --region us-east-1
aws cloudformation wait stack-delete-complete --stack-name practica-waf-acl --region us-east-1

aws cloudformation delete-stack --stack-name practica-waf-backend --region eu-west-1
aws cloudformation wait stack-delete-complete --stack-name practica-waf-backend --region eu-west-1
```

> La distribución de CloudFront puede tardar varios minutos en deshabilitarse antes de poder eliminarse del todo; si el delete del stack `practica-waf-edge` se queda colgado, es normal — espera.

## Preguntas para el alumno (evaluación)

1. ¿Por qué el WebACL de CloudFront debe crearse en `us-east-1` aunque el resto de la infraestructura esté en `eu-west-1`?
2. ¿Por qué una API Key **no** es un mecanismo de autenticación fuerte, y qué la complementa aquí?
3. Si quisieras que el Lambda Authorizer valide un JWT por partner en vez de un secreto compartido, ¿qué cambiarías en el código del Authorizer?
4. ¿Qué pasaría si `AuthorizerResultTtlInSeconds` estuviera a 300 en vez de 0, y rotases el secreto sin esperar ese tiempo?
