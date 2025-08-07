package extension.gql;

import burp.BurpExtender;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import extension.utils.Logger;

public class GqlRequestParser {

  private static Logger logger = BurpExtender.getLogger();

  public java.util.List<GqlRequest> parseBatch(String requestBody){
    java.util.List<GqlRequest> requests = new java.util.ArrayList<>();
    try {
      JsonParser parser = new JsonParser();
      JsonElement root = parser.parse(requestBody);
      if (root.isJsonArray()) {
        int index = 0;
        for (JsonElement el : root.getAsJsonArray()) {
          if (el.isJsonObject()) {
            String objStr = el.toString();
            String query = tryRead(objStr, GqlRequest.QUERY);
            String variables = tryRead(objStr, GqlRequest.VARIABLES);
            String operationName = tryRead(objStr, GqlRequest.OPERATION_NAME);
            requests.add(new GqlRequest(objStr, query, variables, operationName));
          } else {
            logger.log("Skipped non-object element in GraphQL batch at index " + index);
          }
          index++;
        }
      } else if (root.isJsonObject()) {
        // single request treated as batch of size 1
        String query = tryRead(requestBody, GqlRequest.QUERY);
        String variables = tryRead(requestBody, GqlRequest.VARIABLES);
        String operationName = tryRead(requestBody, GqlRequest.OPERATION_NAME);
        requests.add(new GqlRequest(requestBody, query, variables, operationName));
      }
    } catch (Exception e) {
      logger.log("Error while parsing GraphQL request batch: " + e.getMessage());
    }
    return requests;
  }

  public GqlRequest parse(String requestBody){
    java.util.List<GqlRequest> list = parseBatch(requestBody);
    return list.isEmpty() ? null : list.get(0);
  }

  private String tryRead(String json, String attribute) {
    try {
      JsonParser parser = new JsonParser();
      JsonElement root = parser.parse(json);
      com.google.gson.JsonObject obj = null;

      if (root.isJsonObject()) {
        obj = root.getAsJsonObject();
      } else if (root.isJsonArray() && root.getAsJsonArray().size() > 0 && root.getAsJsonArray().get(0).isJsonObject()) {
        // Handle batched requests: take the first element of the array
        obj = root.getAsJsonArray().get(0).getAsJsonObject();
      }

      if (obj == null || !obj.has(attribute)) {
        return null;
      }

      JsonElement element = obj.get(attribute);
      if (element instanceof JsonNull) {
        return null;
      }
      if (element instanceof JsonPrimitive) {
        return element.getAsString();
      }
      return element.toString();
    } catch (Exception e) {
      logger.log("Error while reading attribute '" + attribute + "':" + e.getMessage());
      return null;
    }
  }
}
